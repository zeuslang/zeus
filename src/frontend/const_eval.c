#include "frontend/const_eval.h"
#include "core/zeus_core.h"

static uint64_t mask_to_width(uint64_t val, uint64_t bytes, bool is_unsigned) {
    if (bytes >= 8u) {
        return val;
    }
    uint32_t bits = (uint32_t)(bytes * 8u);
    uint64_t mask = (UINT64_C(1) << bits) - 1u;
    uint64_t masked = val & mask;
    if (!is_unsigned) {
        uint64_t sign_bit = UINT64_C(1) << (bits - 1u);
        if ((masked & sign_bit) != 0u) {
            masked |= ~mask;
        }
    }
    return masked;
}

typedef struct ConstSymAddr {
    const void *sym;
    int64_t off;
    bool is_null;
    bool is_weak;
} ConstSymAddr;

static bool eval_const_sym_addr(const ZeusExpr *e, ConstSymAddr *out, uint32_t depth) {
    if (e == NULL || depth > 16u) { return false; }
    while (e->kind == EXPR_CAST && e->cast.operand != NULL &&
           e->type != NULL && (e->type->kind == TY_PTR || e->type->kind == TY_NULLPTR)) {
        e = e->cast.operand;
    }
    if (e->kind == EXPR_INT_LIT && e->int_val == 0u) {
        out->sym = NULL;
        out->off = 0;
        out->is_null = true;
        out->is_weak = false;
        return true;
    }
    if (e->kind == EXPR_FUNC_REF && e->func_ref != NULL) {
        out->sym = (const void *)e->func_ref;
        out->off = 0;
        out->is_null = false;
        out->is_weak = e->func_ref->is_weak;
        return true;
    }
    if (e->kind == EXPR_GLOBAL && e->global != NULL &&
        e->type != NULL && e->type->kind == TY_ARRAY) {
        out->sym = (const void *)e->global;
        out->off = 0;
        out->is_null = false;
        out->is_weak = e->global->is_weak;
        return true;
    }
    if (e->kind == EXPR_STR_LIT && e->str_val.ptr != NULL) {
        out->sym = (const void *)e->str_val.ptr;
        out->off = 0;
        out->is_null = false;
        out->is_weak = false;
        return true;
    }
    if (e->kind == EXPR_UNARY && e->unary.op == UN_ADDR && e->unary.operand != NULL) {
        const ZeusExpr *op = e->unary.operand;
        if (op->kind == EXPR_STR_LIT && op->str_val.ptr != NULL) {
            out->sym = (const void *)op->str_val.ptr;
            out->off = 0;
            out->is_null = false;
            out->is_weak = false;
            return true;
        }
        if (op->kind == EXPR_GLOBAL && op->global != NULL) {
            out->sym = (const void *)op->global;
            out->off = 0;
            out->is_null = false;
            out->is_weak = op->global->is_weak;
            return true;
        }
        if (op->kind == EXPR_FUNC_REF && op->func_ref != NULL) {
            out->sym = (const void *)op->func_ref;
            out->off = 0;
            out->is_null = false;
            out->is_weak = op->func_ref->is_weak;
            return true;
        }
        if (op->kind == EXPR_MEMBER && !op->member.is_arrow && op->member.base != NULL) {
            ZeusExpr addr_base;
            memset(&addr_base, 0, sizeof(addr_base));
            addr_base.kind = EXPR_UNARY;
            addr_base.unary.op = UN_ADDR;
            addr_base.unary.operand = op->member.base;
            if (eval_const_sym_addr(&addr_base, out, depth + 1u)) {
                out->off += (int64_t)op->member.total_offset;
                return true;
            }
        }
    }
    return false;
}

#define CONST_EVAL_MAX_DEPTH 256u

static bool eval_u64_ex_rec(const ZeusExpr *e, ZeusDiagList *diags, bool fold_const_vars,
                            uint64_t *out, bool *out_unsigned, uint32_t depth);
static bool eval_u64_rec(const ZeusExpr *e, ZeusDiagList *diags, uint64_t *out,
                         bool *out_unsigned, uint32_t depth);
static bool eval_f64_rec(const ZeusExpr *e, ZeusDiagList *diags, double *out, uint32_t depth);
static bool eval_u128_rec(const ZeusExpr *e, ZeusDiagList *diags, ZeusU128 *out,
                          bool *out_unsigned, uint32_t depth);
static bool eval_bool_const_rec(const ZeusExpr *e, ZeusDiagList *diags, bool *out, uint32_t depth);
static bool eval_addr_offset_rec(const ZeusExpr *e, ZeusDiagList *diags, uint64_t *out, uint32_t depth);

static inline ZeusU128 u128_from_u64(uint64_t v, bool is_unsigned) {
    ZeusU128 r;
    r.lo = v;
    r.hi = (!is_unsigned && (v >> 63) != 0u) ? UINT64_MAX : 0u;
    return r;
}

static inline ZeusU128 u128_add(ZeusU128 a, ZeusU128 b) {
    ZeusU128 r;
    r.lo = a.lo + b.lo;
    r.hi = a.hi + b.hi + (r.lo < a.lo ? 1u : 0u);
    return r;
}

static inline ZeusU128 u128_sub(ZeusU128 a, ZeusU128 b) {
    ZeusU128 r;
    r.lo = a.lo - b.lo;
    r.hi = a.hi - b.hi - (a.lo < b.lo ? 1u : 0u);
    return r;
}

static inline ZeusU128 u128_neg(ZeusU128 a) {
    ZeusU128 z = {0u, 0u};
    return u128_sub(z, a);
}

static ZeusU128 u128_mul(ZeusU128 a, ZeusU128 b) {
    uint64_t a0 = a.lo & UINT64_C(0xffffffff), a1 = a.lo >> 32;
    uint64_t b0 = b.lo & UINT64_C(0xffffffff), b1 = b.lo >> 32;
    uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
    uint64_t mid = (p00 >> 32) + (p01 & UINT64_C(0xffffffff)) + (p10 & UINT64_C(0xffffffff));
    uint64_t hi_lo = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
    ZeusU128 r;
    r.lo = a.lo * b.lo;
    r.hi = hi_lo + a.lo * b.hi + a.hi * b.lo;
    return r;
}

static ZeusU128 u128_shl(ZeusU128 a, uint32_t sh) {
    sh &= 127u;
    ZeusU128 r = {0u, 0u};
    if (sh == 0u) { return a; }
    if (sh < 64u) {
        r.lo = a.lo << sh;
        r.hi = (a.hi << sh) | (a.lo >> (64u - sh));
    } else {
        r.lo = 0u;
        r.hi = a.lo << (sh - 64u);
    }
    return r;
}

static ZeusU128 u128_lshr(ZeusU128 a, uint32_t sh) {
    sh &= 127u;
    ZeusU128 r = {0u, 0u};
    if (sh == 0u) { return a; }
    if (sh < 64u) {
        r.lo = (a.lo >> sh) | (a.hi << (64u - sh));
        r.hi = a.hi >> sh;
    } else {
        r.lo = a.hi >> (sh - 64u);
        r.hi = 0u;
    }
    return r;
}

static ZeusU128 s128_ashr(ZeusU128 a, uint32_t sh) {
    sh &= 127u;
    if (sh == 0u) { return a; }
    bool neg = (a.hi >> 63) != 0u;
    uint64_t fill = neg ? UINT64_MAX : 0u;
    ZeusU128 r;
    if (sh < 64u) {
        r.lo = (a.lo >> sh) | (a.hi << (64u - sh));
        r.hi = (a.hi >> sh) | (fill << (64u - sh));
    } else {
        uint32_t s = sh - 64u;
        r.lo = (s == 0u) ? a.hi : ((a.hi >> s) | (fill << (64u - s)));
        r.hi = fill;
    }
    return r;
}

static int u128_cmp_u(ZeusU128 a, ZeusU128 b) {
    if (a.hi != b.hi) { return a.hi < b.hi ? -1 : 1; }
    if (a.lo != b.lo) { return a.lo < b.lo ? -1 : 1; }
    return 0;
}

static int s128_cmp_s(ZeusU128 a, ZeusU128 b) {
    int64_t ah = (int64_t)a.hi, bh = (int64_t)b.hi;
    if (ah != bh) { return ah < bh ? -1 : 1; }
    if (a.lo != b.lo) { return a.lo < b.lo ? -1 : 1; }
    return 0;
}

static bool u128_udivmod(ZeusU128 n, ZeusU128 d, ZeusU128 *out_q, ZeusU128 *out_r) {
    if (d.lo == 0u && d.hi == 0u) { return false; }
    ZeusU128 q = {0u, 0u}, r = {0u, 0u};
    for (int i = 127; i >= 0; i--) {
        uint64_t rcarry = r.hi >> 63;
        r.hi = (r.hi << 1) | (r.lo >> 63);
        r.lo = (r.lo << 1) | (((i >= 64 ? (n.hi >> (i - 64)) : (n.lo >> i)) & 1u));
        if (rcarry != 0u || u128_cmp_u(r, d) >= 0) {
            r = u128_sub(r, d);
            if (i >= 64) { q.hi |= (UINT64_C(1) << (i - 64)); }
            else { q.lo |= (UINT64_C(1) << i); }
        }
    }
    if (out_q != NULL) { *out_q = q; }
    if (out_r != NULL) { *out_r = r; }
    return true;
}

static bool expr_uses_int128(const ZeusExpr *e) {
    if (e == NULL) { return false; }
    if (zeus_type_is_int128(e->type)) { return true; }
    switch (e->kind) {
        case EXPR_CAST: return zeus_type_is_int128(e->cast.operand != NULL ? e->cast.operand->type : NULL);
        case EXPR_UNARY: return zeus_type_is_int128(e->unary.operand != NULL ? e->unary.operand->type : NULL);
        case EXPR_BINARY:
            return zeus_type_is_int128(e->binary.lhs != NULL ? e->binary.lhs->type : NULL) ||
                   zeus_type_is_int128(e->binary.rhs != NULL ? e->binary.rhs->type : NULL);
        default: return false;
    }
}

static bool eval_u128_rec(const ZeusExpr *e, ZeusDiagList *diags, ZeusU128 *out,
                          bool *out_unsigned, uint32_t depth) {
    if (e == NULL || out == NULL || depth >= CONST_EVAL_MAX_DEPTH) { return false; }
    if (!expr_uses_int128(e)) {
        uint64_t v = 0u;
        bool vu = false;
        if (!eval_u64_rec(e, diags, &v, &vu, depth + 1u)) { return false; }
        *out = u128_from_u64(v, vu);
        if (out_unsigned != NULL) { *out_unsigned = vu; }
        return true;
    }
    switch (e->kind) {
        case EXPR_INT_LIT: {
            bool u = e->type != NULL && e->type->is_unsigned;
            *out = u128_from_u64(e->int_val, u);
            if (out_unsigned != NULL) { *out_unsigned = u; }
            return true;
        }
        case EXPR_CAST: {
            if (e->cast.operand != NULL && zeus_type_is_float(e->cast.operand->type)) {
                double fv = 0.0;
                if (!eval_f64_rec(e->cast.operand, diags, &fv, depth + 1u)) { return false; }
                bool neg = fv < 0.0;
                double af = neg ? -fv : fv;
                ZeusU128 r = {0u, 0u};
                if (af == af && af >= 1.0) {
                    if (af < 18446744073709551616.0) {
                        r.lo = (uint64_t)af;
                    } else {
                        double hi_d = af / 18446744073709551616.0;
                        r.hi = (hi_d >= 18446744073709551616.0) ? UINT64_MAX : (uint64_t)hi_d;
                        double rem = af - (double)r.hi * 18446744073709551616.0;
                        if (rem > 0.0) {
                            r.lo = (rem >= 18446744073709551616.0) ? UINT64_MAX : (uint64_t)rem;
                        }
                    }
                }
                if (neg && !e->type->is_unsigned) { r = u128_neg(r); }
                *out = r;
                if (out_unsigned != NULL) { *out_unsigned = e->type->is_unsigned; }
                return true;
            }
            ZeusU128 sub = {0u, 0u};
            bool sub_u = false;
            if (!eval_u128_rec(e->cast.operand, diags, &sub, &sub_u, depth + 1u)) { return false; }
            if (e->type->kind == TY_BOOL) {
                out->lo = (sub.lo != 0u || sub.hi != 0u) ? 1u : 0u;
                out->hi = 0u;
                if (out_unsigned != NULL) { *out_unsigned = true; }
                return true;
            }
            if (zeus_type_is_int128(e->type)) {
                *out = sub;
                if (out_unsigned != NULL) { *out_unsigned = e->type->is_unsigned; }
                return true;
            }
            if (zeus_type_is_integer(e->type) || e->type->kind == TY_PTR) {
                bool dst_u = e->type->is_unsigned || e->type->kind == TY_PTR;
                uint64_t m = mask_to_width(sub.lo, e->type->size, dst_u);
                *out = u128_from_u64(m, dst_u);
                if (out_unsigned != NULL) { *out_unsigned = dst_u; }
                return true;
            }
            return false;
        }
        case EXPR_UNARY: {
            ZeusU128 v = {0u, 0u};
            bool vu = false;
            if (!eval_u128_rec(e->unary.operand, diags, &v, &vu, depth + 1u)) { return false; }
            switch (e->unary.op) {
                case UN_POS: *out = v; if (out_unsigned) { *out_unsigned = vu; } return true;
                case UN_NEG: *out = u128_neg(v); if (out_unsigned) { *out_unsigned = e->type->is_unsigned; } return true;
                case UN_BITNOT: out->lo = ~v.lo; out->hi = ~v.hi; if (out_unsigned) { *out_unsigned = e->type->is_unsigned; } return true;
                case UN_LOGNOT: out->lo = (v.lo == 0u && v.hi == 0u) ? 1u : 0u; out->hi = 0u; if (out_unsigned) { *out_unsigned = false; } return true;
                default: return false;
            }
        }
        case EXPR_COMMA:
            return eval_u128_rec(e->comma.rhs, diags, out, out_unsigned, depth + 1u);
        case EXPR_BINARY: {
            if (e->binary.op == BIN_LOGAND || e->binary.op == BIN_LOGOR) {
                ZeusU128 lv = {0u, 0u};
                if (!eval_u128_rec(e->binary.lhs, diags, &lv, NULL, depth + 1u)) { return false; }
                bool lb = (lv.lo != 0u || lv.hi != 0u);
                if (e->binary.op == BIN_LOGAND && !lb) { out->lo = 0u; out->hi = 0u; if (out_unsigned) *out_unsigned = false; return true; }
                if (e->binary.op == BIN_LOGOR && lb) { out->lo = 1u; out->hi = 0u; if (out_unsigned) *out_unsigned = false; return true; }
                ZeusU128 rv = {0u, 0u};
                if (!eval_u128_rec(e->binary.rhs, diags, &rv, NULL, depth + 1u)) { return false; }
                out->lo = (rv.lo != 0u || rv.hi != 0u) ? 1u : 0u;
                out->hi = 0u;
                if (out_unsigned) { *out_unsigned = false; }
                return true;
            }
            ZeusU128 l = {0u, 0u}, r = {0u, 0u};
            bool lu = false, ru = false;
            if (!eval_u128_rec(e->binary.lhs, diags, &l, &lu, depth + 1u) ||
                !eval_u128_rec(e->binary.rhs, diags, &r, &ru, depth + 1u)) { return false; }
            bool is_u = (e->type != NULL && e->type->is_unsigned);
            bool cmp_u = lu || ru;
            switch (e->binary.op) {
                case BIN_ADD: *out = u128_add(l, r); break;
                case BIN_SUB: *out = u128_sub(l, r); break;
                case BIN_MUL: *out = u128_mul(l, r); break;
                case BIN_DIV:
                case BIN_MOD: {
                    if (is_u) {
                        ZeusU128 q, rem;
                        if (!u128_udivmod(l, r, &q, &rem)) { return false; }
                        *out = (e->binary.op == BIN_DIV) ? q : rem;
                    } else {
                        bool ln = (l.hi >> 63) != 0u, rn = (r.hi >> 63) != 0u;
                        ZeusU128 al = ln ? u128_neg(l) : l;
                        ZeusU128 ar = rn ? u128_neg(r) : r;
                        ZeusU128 q, rem;
                        if (!u128_udivmod(al, ar, &q, &rem)) { return false; }
                        if (e->binary.op == BIN_DIV) { *out = (ln != rn) ? u128_neg(q) : q; }
                        else { *out = ln ? u128_neg(rem) : rem; }
                    }
                    break;
                }
                case BIN_BITAND: out->lo = l.lo & r.lo; out->hi = l.hi & r.hi; break;
                case BIN_BITOR:  out->lo = l.lo | r.lo; out->hi = l.hi | r.hi; break;
                case BIN_BITXOR: out->lo = l.lo ^ r.lo; out->hi = l.hi ^ r.hi; break;
                case BIN_SHL: *out = u128_shl(l, (uint32_t)r.lo); break;
                case BIN_SHR: *out = is_u ? u128_lshr(l, (uint32_t)r.lo) : s128_ashr(l, (uint32_t)r.lo); break;
                case BIN_EQ: out->lo = (l.lo == r.lo && l.hi == r.hi) ? 1u : 0u; out->hi = 0u; is_u = false; break;
                case BIN_NE: out->lo = (l.lo != r.lo || l.hi != r.hi) ? 1u : 0u; out->hi = 0u; is_u = false; break;
                case BIN_LT: out->lo = ((cmp_u ? u128_cmp_u(l, r) : s128_cmp_s(l, r)) < 0) ? 1u : 0u; out->hi = 0u; is_u = false; break;
                case BIN_LE: out->lo = ((cmp_u ? u128_cmp_u(l, r) : s128_cmp_s(l, r)) <= 0) ? 1u : 0u; out->hi = 0u; is_u = false; break;
                case BIN_GT: out->lo = ((cmp_u ? u128_cmp_u(l, r) : s128_cmp_s(l, r)) > 0) ? 1u : 0u; out->hi = 0u; is_u = false; break;
                case BIN_GE: out->lo = ((cmp_u ? u128_cmp_u(l, r) : s128_cmp_s(l, r)) >= 0) ? 1u : 0u; out->hi = 0u; is_u = false; break;
                default: return false;
            }
            if (out_unsigned != NULL) { *out_unsigned = is_u; }
            return true;
        }
        case EXPR_TERNARY: {
            bool cond = false;
            if (!eval_bool_const_rec(e->ternary.cond, diags, &cond, depth + 1u)) { return false; }
            return eval_u128_rec(cond ? e->ternary.then_expr : e->ternary.else_expr,
                                 diags, out, out_unsigned, depth + 1u);
        }
        default:
            return false;
    }
}

bool zeus_eval_const_i128(const ZeusExpr *e, ZeusDiagList *diags, ZeusU128 *out, bool *out_unsigned) {
    return eval_u128_rec(e, diags, out, out_unsigned, 0u);
}

static bool eval_bool_const_rec(const ZeusExpr *e, ZeusDiagList *diags, bool *out, uint32_t depth) {
    if (e == NULL || depth >= CONST_EVAL_MAX_DEPTH) { return false; }
    if (expr_uses_int128(e)) {
        ZeusU128 v128 = {0u, 0u};
        if (eval_u128_rec(e, diags, &v128, NULL, depth + 1u)) {
            *out = (v128.lo != 0u || v128.hi != 0u);
            return true;
        }
    }
    if (e->kind == EXPR_STR_LIT ||
        (e->kind == EXPR_UNARY && e->unary.op == UN_ADDR &&
         e->unary.operand != NULL && e->unary.operand->kind == EXPR_STR_LIT)) {
        *out = true;
        return true;
    }
    if (e->kind == EXPR_CAST && e->cast.operand != NULL &&
        e->cast.operand->kind == EXPR_STR_LIT &&
        e->type != NULL && (e->type->kind == TY_PTR || e->type->kind == TY_BOOL)) {
        *out = true;
        return true;
    }
    if (e->type != NULL && zeus_type_is_float(e->type)) {
        double fv = 0.0;
        if (!eval_f64_rec(e, diags, &fv, depth + 1u)) { return false; }
        *out = (fv != 0.0);
        return true;
    }
    uint64_t iv = 0u;
    bool iu = false;
    if (!eval_u64_rec(e, diags, &iv, &iu, depth + 1u)) { return false; }
    *out = (iv != 0u);
    return true;
}

static bool eval_f64_rec(const ZeusExpr *e, ZeusDiagList *diags, double *out, uint32_t depth) {
    if (e == NULL || depth >= CONST_EVAL_MAX_DEPTH) { return false; }
    if (e->kind == EXPR_FLOAT_LIT) { *out = e->float_val; return true; }
    if (e->kind == EXPR_VAR && e->var != NULL && e->var->is_constexpr) {
        if (e->var->has_const_fval) { *out = e->var->const_fval; return true; }
        if (e->var->has_const_val) {
            *out = e->var->const_is_unsigned ? (double)e->var->const_val
                                             : (double)(int64_t)e->var->const_val;
            return true;
        }
        return false;
    }
    if (e->kind == EXPR_GLOBAL && e->global != NULL && e->global->is_constexpr) {
        if (e->global->has_const_fval) { *out = e->global->const_fval; return true; }
        if (e->global->has_const_val) {
            *out = e->global->const_is_unsigned ? (double)e->global->const_val
                                                : (double)(int64_t)e->global->const_val;
            return true;
        }
        return false;
    }
    if (e->kind == EXPR_INT_LIT) {
        *out = (e->type != NULL && e->type->is_unsigned) ? (double)e->int_val
                                                         : (double)(int64_t)e->int_val;
        return true;
    }
    if (e->kind == EXPR_CAST) {
        if (e->cast.operand != NULL && zeus_type_is_float(e->cast.operand->type)) {
            if (!eval_f64_rec(e->cast.operand, diags, out, depth + 1u)) { return false; }
            if (e->type != NULL && e->type->kind == TY_FLOAT) { *out = (double)(float)*out; }
            else if (e->type != NULL && e->type->kind == TY_F16) {
                *out = (double)zeus_f16_bits_to_f32(zeus_f32_to_f16_bits((float)*out));
            }
            return true;
        }
        uint64_t iv = 0u;
        bool iu = false;
        if (!eval_u64_rec(e->cast.operand, diags, &iv, &iu, depth + 1u)) { return false; }
        *out = iu ? (double)iv : (double)(int64_t)iv;
        if (e->type != NULL && e->type->kind == TY_FLOAT) { *out = (double)(float)*out; }
        else if (e->type != NULL && e->type->kind == TY_F16) {
            *out = (double)zeus_f16_bits_to_f32(zeus_f32_to_f16_bits((float)*out));
        }
        return true;
    }
    if (e->kind == EXPR_UNARY && e->unary.op == UN_POS) {
        return eval_f64_rec(e->unary.operand, diags, out, depth + 1u);
    }
    if (e->kind == EXPR_UNARY && e->unary.op == UN_NEG) {
        double v = 0.0;
        if (!eval_f64_rec(e->unary.operand, diags, &v, depth + 1u)) { return false; }
        *out = -v;
        return true;
    }
    if (e->kind == EXPR_BINARY) {
        double l = 0.0, r = 0.0;
        if (!eval_f64_rec(e->binary.lhs, diags, &l, depth + 1u) ||
            !eval_f64_rec(e->binary.rhs, diags, &r, depth + 1u)) {
            return false;
        }
        switch (e->binary.op) {
            case BIN_ADD: *out = l + r; break;
            case BIN_SUB: *out = l - r; break;
            case BIN_MUL: *out = l * r; break;
            case BIN_DIV: *out = l / r; break;
            default: return false;
        }
        if (e->type != NULL && e->type->kind == TY_FLOAT) { *out = (double)(float)*out; }
        else if (e->type != NULL && e->type->kind == TY_F16) {
            *out = (double)zeus_f16_bits_to_f32(zeus_f32_to_f16_bits((float)*out));
        }
        return true;
    }
    return false;
}

static bool eval_addr_offset_rec(const ZeusExpr *e, ZeusDiagList *diags, uint64_t *out, uint32_t depth) {
    if (e == NULL || depth >= CONST_EVAL_MAX_DEPTH) {
        return false;
    }
    if (e->kind == EXPR_UNARY && e->unary.op == UN_DEREF) {
        bool du = false;
        return eval_u64_rec(e->unary.operand, diags, out, &du, depth + 1u);
    }
    if (e->kind == EXPR_MEMBER) {
        uint64_t base = 0u;
        if (e->member.is_arrow) {
            bool bu = false;
            if (!eval_u64_rec(e->member.base, diags, &base, &bu, depth + 1u)) {
                return false;
            }
        } else {
            if (!eval_addr_offset_rec(e->member.base, diags, &base, depth + 1u)) {
                return false;
            }
        }
        *out = base + e->member.total_offset;
        return true;
    }
    return false;
}

static bool eval_u64_rec(const ZeusExpr *e, ZeusDiagList *diags, uint64_t *out,
                         bool *out_unsigned, uint32_t depth) {
    return eval_u64_ex_rec(e, diags, false, out, out_unsigned, depth);
}

static bool eval_u64_ex_rec(const ZeusExpr *e, ZeusDiagList *diags, bool fold_const_vars,
                            uint64_t *out, bool *out_unsigned, uint32_t depth) {
    if (e == NULL || depth >= CONST_EVAL_MAX_DEPTH) {
        return false;
    }
    if (expr_uses_int128(e)) {
        ZeusU128 v128 = {0u, 0u};
        bool u128 = false;
        if (!eval_u128_rec(e, diags, &v128, &u128, depth + 1u)) { return false; }
        *out = v128.lo;
        *out_unsigned = u128;
        return true;
    }

    switch (e->kind) {
        case EXPR_INT_LIT:
            *out = e->int_val;
            *out_unsigned = e->type != NULL && e->type->is_unsigned;
            return true;

        case EXPR_VAR:
            if (e->var != NULL && e->var->has_const_val &&
                (e->var->is_constexpr || fold_const_vars)) {
                *out = e->var->const_val;
                *out_unsigned = e->var->const_is_unsigned;
                return true;
            }
            return false;

        case EXPR_GLOBAL:
            if (e->global != NULL && e->global->has_const_val &&
                (e->global->is_constexpr || fold_const_vars)) {
                *out = e->global->const_val;
                *out_unsigned = e->global->const_is_unsigned;
                return true;
            }
            return false;

        case EXPR_CALL: {
            if (e->call.callee == NULL || e->call.callee->kind != EXPR_FUNC_REF ||
                e->call.callee->func_ref == NULL || e->call.callee->func_ref->name.ptr == NULL) {
                return false;
            }
            const char *fn = e->call.callee->func_ref->name.ptr;
            if (fn[0] != '_' || fn[1] != '_') { return false; }

            /* 3-arg __builtin_{add,sub,mul}_overflow_p(a, b, (T)0) */
            if (e->call.arg_count == 3u &&
                (strcmp(fn, "__builtin_add_overflow_p") == 0 ||
                 strcmp(fn, "__builtin_sub_overflow_p") == 0 ||
                 strcmp(fn, "__builtin_mul_overflow_p") == 0)) {
                const ZeusType *ta = e->call.args[0]->type;
                const ZeusType *tb = e->call.args[1]->type;
                const ZeusType *tr = e->call.args[2]->type;
                if (ta == NULL || tb == NULL || tr == NULL ||
                    !zeus_type_is_integer(ta) || !zeus_type_is_integer(tb) ||
                    !zeus_type_is_integer(tr)) {
                    return false;
                }
                uint64_t av = 0u, bv = 0u;
                bool au = false, bu = false;
                if (!eval_u64_rec(e->call.args[0], diags, &av, &au, depth + 1u) ||
                    !eval_u64_rec(e->call.args[1], diags, &bv, &bu, depth + 1u)) {
                    return false;
                }
                /* Exact signed 128-bit arithmetic using 64-bit halves (strict ISO C11, no __int128) */
                uint64_t a_lo = av;
                uint64_t a_hi = ta->is_unsigned ? 0u : ((av >> 63) != 0u ? UINT64_MAX : 0u);
                uint64_t b_lo = bv;
                uint64_t b_hi = tb->is_unsigned ? 0u : ((bv >> 63) != 0u ? UINT64_MAX : 0u);
                uint64_t r_lo = 0u, r_hi = 0u;
                if (strcmp(fn, "__builtin_add_overflow_p") == 0) {
                    r_lo = a_lo + b_lo;
                    r_hi = a_hi + b_hi + (r_lo < a_lo ? 1u : 0u);
                } else if (strcmp(fn, "__builtin_sub_overflow_p") == 0) {
                    r_lo = a_lo - b_lo;
                    r_hi = a_hi - b_hi - (a_lo < b_lo ? 1u : 0u);
                } else {
                    uint64_t a0 = a_lo & 0xffffffffULL, a1 = a_lo >> 32;
                    uint64_t b0 = b_lo & 0xffffffffULL, b1 = b_lo >> 32;
                    uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
                    uint64_t mid = (p00 >> 32) + (p01 & 0xffffffffULL) + (p10 & 0xffffffffULL);
                    uint64_t p_hi_u = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
                    r_hi = p_hi_u - (a_hi & b_lo) - (b_hi & a_lo);
                    r_lo = a_lo * b_lo;
                }
                bool ov = false;
                if (tr->kind == TY_BOOL) {
                    ov = (r_hi != 0u || r_lo > 1u);
                } else if (tr->size >= 16u) {
                    /* Exact 128-bit range check for 64-bit operands */
                    bool is_mul = (strcmp(fn, "__builtin_mul_overflow_p") == 0);
                    bool both_u = ta->is_unsigned && tb->is_unsigned;
                    bool res_neg = !(is_mul && both_u) && ((r_hi >> 63) != 0u);
                    if (tr->is_unsigned) {
                        ov = res_neg;
                    } else {
                        ov = (is_mul && both_u && ((r_hi >> 63) != 0u));
                    }
                } else if (tr->is_unsigned) {
                    uint64_t max_u = (tr->size >= 8u) ? UINT64_MAX : ((UINT64_C(1) << (tr->size * 8u)) - 1u);
                    ov = (r_hi != 0u || r_lo > max_u);
                } else {
                    uint32_t bits = (uint32_t)(tr->size * 8u);
                    uint64_t sext_lo = r_lo;
                    if (bits < 64u) {
                        uint64_t m = (UINT64_C(1) << bits) - 1u;
                        sext_lo = r_lo & m;
                        if ((sext_lo & (UINT64_C(1) << (bits - 1u))) != 0u) { sext_lo |= ~m; }
                    }
                    uint64_t exp_hi = ((sext_lo >> 63) != 0u) ? UINT64_MAX : 0u;
                    ov = (r_hi != exp_hi || r_lo != sext_lo);
                }
                *out = ov ? 1u : 0u;
                *out_unsigned = false;
                return true;
            }

            /* 2-arg rotate builtins */
            if (e->call.arg_count == 2u &&
                (strncmp(fn, "__builtin_rotateleft", 20u) == 0 ||
                 strncmp(fn, "__builtin_rotateright", 21u) == 0)) {
                uint64_t av = 0u, sv = 0u;
                bool au = false, su = false;
                if (!eval_u64_rec(e->call.args[0], diags, &av, &au, depth + 1u) ||
                    !eval_u64_rec(e->call.args[1], diags, &sv, &su, depth + 1u)) {
                    return false;
                }
                bool is_left = (fn[16] == 'l');
                const char *ws = fn + (is_left ? 20 : 21);
                uint32_t w = (strcmp(ws, "8") == 0) ? 8u :
                             (strcmp(ws, "16") == 0) ? 16u :
                             (strcmp(ws, "32") == 0) ? 32u :
                             (strcmp(ws, "64") == 0) ? 64u : 0u;
                if (w == 0u) { return false; }
                uint64_t mask = (w == 64u) ? UINT64_MAX : ((UINT64_C(1) << w) - 1u);
                uint64_t x = av & mask;
                uint32_t s = (uint32_t)(sv & (uint64_t)(w - 1u));
                uint64_t r = (s == 0u)
                                 ? x
                                 : (is_left ? (((x << s) | (x >> (w - s))) & mask)
                                            : (((x >> s) | (x << (w - s))) & mask));
                *out = r;
                *out_unsigned = true;
                return true;
            }

            if (e->call.arg_count != 1u) {
                return false;
            }
            uint64_t av = 0u;
            bool au = false;
            if (!eval_u64_rec(e->call.args[0], diags, &av, &au, depth + 1u)) { return false; }
            bool is_long_32 = (e->call.args[0] != NULL && e->call.args[0]->type != NULL &&
                               e->call.args[0]->type->size == 4u);
            if (strcmp(fn, "__builtin_popcount") == 0 ||
                strcmp(fn, "__builtin_popcountl") == 0 ||
                strcmp(fn, "__builtin_popcountll") == 0 ||
                strcmp(fn, "__builtin_parity") == 0 ||
                strcmp(fn, "__builtin_parityl") == 0 ||
                strcmp(fn, "__builtin_parityll") == 0) {
                bool is_parity = (fn[10] == 'p' && fn[11] == 'a');
                bool is_32 = (strcmp(fn, "__builtin_popcount") == 0 ||
                              strcmp(fn, "__builtin_parity") == 0) ||
                             ((strcmp(fn, "__builtin_popcountl") == 0 ||
                               strcmp(fn, "__builtin_parityl") == 0) && is_long_32);
                uint64_t x = is_32 ? (av & UINT32_MAX) : av;
                uint64_t c = 0u;
                while (x != 0u) { x &= (x - 1u); c++; }
                *out = is_parity ? (c & 1u) : c;
                *out_unsigned = false;
                return true;
            }
            if (strcmp(fn, "__builtin_ffs") == 0 ||
                strcmp(fn, "__builtin_ffsl") == 0 ||
                strcmp(fn, "__builtin_ffsll") == 0) {
                bool is_32 = (strcmp(fn, "__builtin_ffs") == 0) ||
                             (strcmp(fn, "__builtin_ffsl") == 0 && is_long_32);
                uint64_t x = is_32 ? (av & UINT32_MAX) : av;
                if (x == 0u) { *out = 0u; *out_unsigned = false; return true; }
                uint64_t c = 1u;
                while ((x & 1u) == 0u) { x >>= 1; c++; }
                *out = c; *out_unsigned = false; return true;
            }
            if (strcmp(fn, "__builtin_clrsb") == 0 ||
                strcmp(fn, "__builtin_clrsbl") == 0 ||
                strcmp(fn, "__builtin_clrsbll") == 0) {
                bool is_32 = (strcmp(fn, "__builtin_clrsb") == 0) ||
                             (strcmp(fn, "__builtin_clrsbl") == 0 && is_long_32);
                uint32_t w = is_32 ? 32u : 64u;
                uint64_t x = is_32 ? (av & UINT32_MAX) : av;
                uint64_t sign = (x >> (w - 1u)) & 1u;
                uint64_t c = 0u;
                for (uint32_t bi = w - 1u; bi > 0u; bi--) {
                    if (((x >> (bi - 1u)) & 1u) != sign) { break; }
                    c++;
                }
                *out = c; *out_unsigned = false; return true;
            }
            if (strncmp(fn, "__builtin_bitreverse", 20u) == 0) {
                const char *ws = fn + 20;
                uint32_t w = (strcmp(ws, "8") == 0) ? 8u :
                             (strcmp(ws, "16") == 0) ? 16u :
                             (strcmp(ws, "32") == 0) ? 32u :
                             (strcmp(ws, "64") == 0) ? 64u : 0u;
                if (w == 0u) { return false; }
                uint64_t r = 0u;
                for (uint32_t bi = 0u; bi < w; bi++) {
                    if (((av >> bi) & 1u) != 0u) {
                        r |= UINT64_C(1) << (w - 1u - bi);
                    }
                }
                *out = r; *out_unsigned = true; return true;
            }
            if (strcmp(fn, "__builtin_clz") == 0 ||
                (strcmp(fn, "__builtin_clzl") == 0 && is_long_32)) {
                uint32_t x = (uint32_t)av;
                if (x == 0u) { return false; }
                uint64_t c = 0u;
                while ((x & 0x80000000u) == 0u) { x <<= 1; c++; }
                *out = c; *out_unsigned = false; return true;
            }
            if ((strcmp(fn, "__builtin_clzl") == 0 || strcmp(fn, "__builtin_clzll") == 0) && av != 0u) {
                uint64_t x = av;
                uint64_t c = 0u;
                while ((x & (UINT64_C(1) << 63)) == 0u) { x <<= 1; c++; }
                *out = c; *out_unsigned = false; return true;
            }
            if (strcmp(fn, "__builtin_ctz") == 0 ||
                (strcmp(fn, "__builtin_ctzl") == 0 && is_long_32)) {
                uint32_t x = (uint32_t)av;
                if (x == 0u) { return false; }
                uint64_t c = 0u;
                while ((x & 1u) == 0u) { x >>= 1; c++; }
                *out = c; *out_unsigned = false; return true;
            }
            if ((strcmp(fn, "__builtin_ctzl") == 0 || strcmp(fn, "__builtin_ctzll") == 0) && av != 0u) {
                uint64_t x = av;
                uint64_t c = 0u;
                while ((x & 1u) == 0u) { x >>= 1; c++; }
                *out = c; *out_unsigned = false; return true;
            }
            if (strcmp(fn, "__builtin_bswap16") == 0) {
                uint16_t x = (uint16_t)av;
                *out = (uint64_t)(uint16_t)((x >> 8) | (x << 8));
                *out_unsigned = true; return true;
            }
            if (strcmp(fn, "__builtin_bswap32") == 0) {
                uint32_t x = (uint32_t)av;
                *out = (uint64_t)(((x & 0x000000ffu) << 24) | ((x & 0x0000ff00u) << 8) |
                                  ((x & 0x00ff0000u) >> 8) | ((x & 0xff000000u) >> 24));
                *out_unsigned = true; return true;
            }
            if (strcmp(fn, "__builtin_bswap64") == 0) {
                uint64_t x = av;
                *out = ((x & UINT64_C(0x00000000000000ff)) << 56) |
                       ((x & UINT64_C(0x000000000000ff00)) << 40) |
                       ((x & UINT64_C(0x0000000000ff0000)) << 24) |
                       ((x & UINT64_C(0x00000000ff000000)) << 8) |
                       ((x & UINT64_C(0x000000ff00000000)) >> 8) |
                       ((x & UINT64_C(0x0000ff0000000000)) >> 24) |
                       ((x & UINT64_C(0x00ff000000000000)) >> 40) |
                       ((x & UINT64_C(0xff00000000000000)) >> 56);
                *out_unsigned = true; return true;
            }
            return false;
        }

        case EXPR_CAST: {
            if (e->cast.operand != NULL && zeus_type_is_float(e->cast.operand->type)) {
                double fv = 0.0;
                if (!eval_f64_rec(e->cast.operand, diags, &fv, depth + 1u)) { return false; }
                if (e->type->kind == TY_BOOL) {
                    *out = (fv != 0.0) ? 1u : 0u;
                    *out_unsigned = true;
                    return true;
                }
                if (zeus_type_is_integer(e->type)) {
                    uint64_t iv = 0u;
                    if (fv != fv) {
                        iv = 0u; /* NaN */
                    } else if (e->type->is_unsigned) {
                        if (fv <= 0.0) { iv = 0u; }
                        else if (fv >= 18446744073709551616.0) { iv = UINT64_MAX; }
                        else { iv = (uint64_t)fv; }
                    } else {
                        if (fv < -9223372036854775808.0) { iv = (uint64_t)INT64_MIN; }
                        else if (fv >= 9223372036854775808.0) { iv = (uint64_t)INT64_MAX; }
                        else { iv = (uint64_t)(int64_t)fv; }
                    }
                    *out = mask_to_width(iv, e->type->size, e->type->is_unsigned);
                    *out_unsigned = e->type->is_unsigned;
                    return true;
                }
                return false;
            }
            if (e->type->kind == TY_BOOL) {
                bool bv = false;
                if (!eval_bool_const_rec(e->cast.operand, diags, &bv, depth + 1u)) {
                    return false;
                }
                *out = bv ? 1u : 0u;
                *out_unsigned = true;
                return true;
            }
            uint64_t sub = 0u;
            bool sub_u = false;
            if (!eval_u64_ex_rec(e->cast.operand, diags, fold_const_vars, &sub, &sub_u, depth + 1u)) {
                return false;
            }
            if (zeus_type_is_integer(e->type) || e->type->kind == TY_PTR ||
                e->type->kind == TY_NULLPTR) {
                bool dst_u = e->type->is_unsigned || e->type->kind == TY_PTR ||
                             e->type->kind == TY_NULLPTR;
                *out = mask_to_width(sub, e->type->size, dst_u);
                *out_unsigned = dst_u;
                return true;
            }
            return false;
        }

        case EXPR_UNARY: {
            if (e->unary.op == UN_ADDR) {
                uint64_t addr = 0u;
                if (eval_addr_offset_rec(e->unary.operand, diags, &addr, depth + 1u)) {
                    *out = addr;
                    *out_unsigned = true;
                    return true;
                }
                return false;
            }
            if (e->unary.op == UN_LOGNOT) {
                bool bv = false;
                if (!eval_bool_const_rec(e->unary.operand, diags, &bv, depth + 1u)) {
                    return false;
                }
                *out = bv ? 0u : 1u;
                *out_unsigned = false;
                return true;
            }
            uint64_t v = 0u;
            bool vu = false;
            if (!eval_u64_ex_rec(e->unary.operand, diags, fold_const_vars, &v, &vu, depth + 1u)) {
                return false;
            }
            switch (e->unary.op) {
                case UN_POS:
                    *out = v;
                    *out_unsigned = vu;
                    return true;
                case UN_NEG:
                    *out = mask_to_width(0u - v, e->type->size, e->type->is_unsigned);
                    *out_unsigned = e->type->is_unsigned;
                    return true;
                case UN_BITNOT:
                    *out = mask_to_width(~v, e->type->size, e->type->is_unsigned);
                    *out_unsigned = e->type->is_unsigned;
                    return true;
                case UN_LOGNOT:
                    *out = (v == 0u) ? 1u : 0u;
                    *out_unsigned = false;
                    return true;
                default:
                    return false;
            }
        }

        case EXPR_BINARY: {
            if (e->binary.op == BIN_LOGAND || e->binary.op == BIN_LOGOR) {
                bool lv = false;
                if (!eval_bool_const_rec(e->binary.lhs, diags, &lv, depth + 1u)) { return false; }
                if (e->binary.op == BIN_LOGAND && !lv) { *out = 0u; *out_unsigned = false; return true; }
                if (e->binary.op == BIN_LOGOR && lv) { *out = 1u; *out_unsigned = false; return true; }
                bool rv = false;
                if (!eval_bool_const_rec(e->binary.rhs, diags, &rv, depth + 1u)) { return false; }
                *out = rv ? 1u : 0u;
                *out_unsigned = false;
                return true;
            }
            if (e->binary.op >= BIN_EQ && e->binary.op <= BIN_GE &&
                e->binary.lhs != NULL && zeus_type_is_float(e->binary.lhs->type)) {
                double lf = 0.0, rf = 0.0;
                if (!eval_f64_rec(e->binary.lhs, diags, &lf, depth + 1u) ||
                    !eval_f64_rec(e->binary.rhs, diags, &rf, depth + 1u)) {
                    return false;
                }
                bool res = false;
                switch (e->binary.op) {
                    case BIN_EQ: res = (lf == rf); break;
                    case BIN_NE: res = (lf != rf); break;
                    case BIN_LT: res = (lf < rf); break;
                    case BIN_LE: res = (lf <= rf); break;
                    case BIN_GT: res = (lf > rf); break;
                    case BIN_GE: res = (lf >= rf); break;
                    default: break;
                }
                *out = res ? 1u : 0u;
                *out_unsigned = false;
                return true;
            }
            if ((e->binary.op == BIN_EQ || e->binary.op == BIN_NE) &&
                e->binary.lhs != NULL && e->binary.rhs != NULL &&
                ((e->binary.lhs->type != NULL && e->binary.lhs->type->kind == TY_PTR) ||
                 (e->binary.rhs->type != NULL && e->binary.rhs->type->kind == TY_PTR))) {
                ConstSymAddr la, ra;
                if (eval_const_sym_addr(e->binary.lhs, &la, 0u) &&
                    eval_const_sym_addr(e->binary.rhs, &ra, 0u)) {
                    bool foldable = false;
                    bool eq = false;
                    if (la.is_null && ra.is_null) {
                        foldable = true;
                        eq = true;
                    } else if (la.sym != NULL && ra.sym != NULL && la.sym == ra.sym) {
                        foldable = true;
                        eq = (la.off == ra.off);
                    } else if (!la.is_weak && !ra.is_weak) {
                        foldable = true;
                        eq = false;
                    }
                    if (foldable) {
                        bool res = (e->binary.op == BIN_EQ) ? eq : !eq;
                        *out = res ? 1u : 0u;
                        *out_unsigned = false;
                        return true;
                    }
                }
            }
            uint64_t l = 0u, r = 0u;
            bool lu = false, ru = false;
            if (!eval_u64_ex_rec(e->binary.lhs, diags, fold_const_vars, &l, &lu, depth + 1u)) {
                return false;
            }
            if (e->binary.op == BIN_LOGAND) {
                if (l == 0u) { *out = 0u; *out_unsigned = false; return true; }
                if (!eval_u64_ex_rec(e->binary.rhs, diags, fold_const_vars, &r, &ru, depth + 1u)) { return false; }
                *out = (r != 0u) ? 1u : 0u;
                *out_unsigned = false;
                return true;
            }
            if (e->binary.op == BIN_LOGOR) {
                if (l != 0u) { *out = 1u; *out_unsigned = false; return true; }
                if (!eval_u64_ex_rec(e->binary.rhs, diags, fold_const_vars, &r, &ru, depth + 1u)) { return false; }
                *out = (r != 0u) ? 1u : 0u;
                *out_unsigned = false;
                return true;
            }
            if (!eval_u64_ex_rec(e->binary.rhs, diags, fold_const_vars, &r, &ru, depth + 1u)) {
                return false;
            }

            bool is_u = e->binary.lhs->type->is_unsigned || e->binary.lhs->type->kind == TY_PTR;
            int64_t ls = (int64_t)l;
            int64_t rs = (int64_t)r;
            uint64_t res = 0u;

            switch (e->binary.op) {
                case BIN_ADD: res = l + r; break;
                case BIN_SUB: res = l - r; break;
                case BIN_MUL: res = l * r; break;
                case BIN_DIV:
                    if (r == 0u) {
                        if (diags != NULL) {
                            zeus_diag_emit(diags, ZEUS_DIAG_ERROR, e->loc,
                                          "division by zero in constant expression");
                        }
                        return false;
                    }
                    if (is_u) { res = l / r; }
                    else if (ls == INT64_MIN && rs == -1) { res = (uint64_t)INT64_MIN; }
                    else { res = (uint64_t)(ls / rs); }
                    break;
                case BIN_MOD:
                    if (r == 0u) {
                        if (diags != NULL) {
                            zeus_diag_emit(diags, ZEUS_DIAG_ERROR, e->loc,
                                          "modulo by zero in constant expression");
                        }
                        return false;
                    }
                    if (is_u) { res = l % r; }
                    else if (ls == INT64_MIN && rs == -1) { res = 0u; }
                    else { res = (uint64_t)(ls % rs); }
                    break;
                case BIN_SHL: res = l << (r & 63u); break;
                case BIN_SHR:
                    res = is_u ? (l >> (r & 63u)) : (uint64_t)(ls >> (r & 63u));
                    break;
                case BIN_BITAND: res = l & r; break;
                case BIN_BITOR: res = l | r; break;
                case BIN_BITXOR: res = l ^ r; break;
                case BIN_EQ: res = (l == r) ? 1u : 0u; break;
                case BIN_NE: res = (l != r) ? 1u : 0u; break;
                case BIN_LT: res = (is_u ? (l < r) : (ls < rs)) ? 1u : 0u; break;
                case BIN_LE: res = (is_u ? (l <= r) : (ls <= rs)) ? 1u : 0u; break;
                case BIN_GT: res = (is_u ? (l > r) : (ls > rs)) ? 1u : 0u; break;
                case BIN_GE: res = (is_u ? (l >= r) : (ls >= rs)) ? 1u : 0u; break;
                default: return false;
            }
            *out = mask_to_width(res, e->type->size, e->type->is_unsigned);
            *out_unsigned = e->type->is_unsigned;
            return true;
        }

        case EXPR_TERNARY: {
            bool cond_true = false;
            if (!eval_bool_const_rec(e->ternary.cond, diags, &cond_true, depth + 1u)) {
                return false;
            }
            return eval_u64_ex_rec(cond_true ? e->ternary.then_expr : e->ternary.else_expr,
                                   diags, fold_const_vars, out, out_unsigned, depth + 1u);
        }

        case EXPR_COMMA: {
            uint64_t dummy = 0u;
            bool du = false;
            if (!eval_u64_ex_rec(e->comma.lhs, diags, fold_const_vars, &dummy, &du, depth + 1u)) {
                return false;
            }
            return eval_u64_ex_rec(e->comma.rhs, diags, fold_const_vars, out, out_unsigned, depth + 1u);
        }

        default:
            return false;
    }
}

bool zeus_eval_const_int_ex(const ZeusExpr *expr, ZeusDiagList *diags,
                           bool fold_const_vars, int64_t *out_val) {
    ZEUS_ASSERT(out_val != NULL);
    uint64_t u = 0u;
    bool is_u = false;
    if (!eval_u64_ex_rec(expr, diags, fold_const_vars, &u, &is_u, 0u)) {
        return false;
    }
    *out_val = (int64_t)u;
    return true;
}

bool zeus_eval_const_int(const ZeusExpr *expr, ZeusDiagList *diags, int64_t *out_val) {
    return zeus_eval_const_int_ex(expr, diags, false, out_val);
}

bool zeus_eval_const_f64(const ZeusExpr *expr, ZeusDiagList *diags, double *out_val) {
    ZEUS_ASSERT(out_val != NULL);
    return eval_f64_rec(expr, diags, out_val, 0u);
}

bool zeus_expr_is_constant(const ZeusExpr *expr) {
    if (expr == NULL) {
        return false;
    }
    if (expr->kind == EXPR_STR_LIT ||
        (expr->kind == EXPR_UNARY && expr->unary.op == UN_ADDR &&
         expr->unary.operand != NULL && expr->unary.operand->kind == EXPR_STR_LIT)) {
        return true;
    }
    if (expr->kind == EXPR_CAST && expr->cast.operand != NULL &&
        expr->cast.operand->kind == EXPR_STR_LIT) {
        return true;
    }
    uint64_t u = 0u;
    bool is_u = false;
    if (eval_u64_rec(expr, NULL, &u, &is_u, 0u)) {
        return true;
    }
    double fv = 0.0;
    if (eval_f64_rec(expr, NULL, &fv, 0u)) {
        return true;
    }
    return false;
}

static bool enum_compat_with_int(const ZeusType *e, const ZeusType *i) {
    if (e->base != NULL && zeus_type_is_integer(e->base)) {
        return i->kind == e->base->kind;
    }
    if (e->size == 8u) {
        if (i->size != 8u) { return false; }
        return e->is_unsigned ? (i->kind == TY_ULONG || i->kind == TY_ULLONG)
                              : (i->kind == TY_LONG || i->kind == TY_LLONG);
    }
    if (e->size == 1u) { return i->kind == (e->is_unsigned ? TY_UCHAR : TY_SCHAR); }
    if (e->size == 2u) { return i->kind == (e->is_unsigned ? TY_USHORT : TY_SHORT); }
    return i->kind == (e->is_unsigned ? TY_UINT : TY_INT);
}

bool zeus_types_compatible(const ZeusType *a, const ZeusType *b) {
    if (a == b) {
        return true;
    }
    if (a == NULL || b == NULL ||
        a->is_const != b->is_const || a->is_volatile != b->is_volatile ||
        a->is_restrict != b->is_restrict || a->is_atomic != b->is_atomic) {
        return false;
    }
    /* N1570 §6.7.2.2p4: each enumerated type is compatible with its underlying integer type */
    if (a->kind == TY_ENUM && enum_compat_with_int(a, b)) { return true; }
    if (b->kind == TY_ENUM && enum_compat_with_int(b, a)) { return true; }
    if (a->kind != b->kind) {
        return false;
    }
    switch (a->kind) {
        case TY_NULLPTR:
            return true;
        case TY_PTR:
            return zeus_types_compatible(a->base, b->base);
        case TY_ARRAY:
            if (!zeus_types_compatible(a->base, b->base)) {
                return false;
            }
            if (!a->is_incomplete && !b->is_incomplete && a->array_len != b->array_len) {
                return false;
            }
            return true;
        case TY_VECTOR:
            return a->array_len == b->array_len && zeus_types_compatible(a->base, b->base);
        case TY_STRUCT:
        case TY_UNION:
        case TY_ENUM: {
            const ZeusType *ca = a->canon != NULL ? a->canon : a;
            const ZeusType *cb = b->canon != NULL ? b->canon : b;
            return ca == cb ||
                   (ca->fields != NULL && ca->fields == cb->fields && ca->tag.ptr == cb->tag.ptr);
        }
        case TY_FUNC:
            if (!zeus_types_compatible(a->ret, b->ret)) {
                return false;
            }
            if (a->is_unspecified_params || b->is_unspecified_params) {
                return true;
            }
            if (a->param_count != b->param_count || a->is_variadic != b->is_variadic) {
                return false;
            }
            for (uint32_t i = 0u; i < a->param_count; i++) {
                if (!zeus_types_compatible(a->param_types[i], b->param_types[i])) {
                    return false;
                }
            }
            return true;
        default:
            return true;
    }
}

static ZeusField *find_field_rec(const ZeusType *record_ty, ZeusStr name,
                                uint64_t *out_offset, uint32_t depth, uint32_t *budget) {
    if (record_ty == NULL || depth >= 64u || *budget == 0u ||
        (record_ty->kind != TY_STRUCT && record_ty->kind != TY_UNION)) {
        return NULL;
    }
    if (record_ty->fields == NULL && record_ty->canon != NULL) {
        record_ty = record_ty->canon;
    }
    if (record_ty->field_hash != NULL) {
        uint32_t mask = record_ty->field_hash_mask;
        uint32_t idx = (uint32_t)((uintptr_t)name.ptr >> 4) & mask;
        for (;;) {
            const ZeusFieldSlot *sl = &record_ty->field_hash[idx];
            if (sl->name_ptr == name.ptr) {
                if (out_offset != NULL) { *out_offset = sl->total_offset; }
                return sl->field;
            }
            if (sl->name_ptr == NULL) {
                return NULL;
            }
            idx = (idx + 1u) & mask;
        }
    }
    for (ZeusField *f = record_ty->fields; f != NULL; f = f->next) {
        if (*budget == 0u) { return NULL; }
        (*budget)--;
        if (f->name.ptr != NULL && f->name.ptr == name.ptr) {
            if (out_offset != NULL) {
                *out_offset = f->offset;
            }
            return f;
        }
        /* C11 6.7.2.1p13: recurse into anonymous struct/union members */
        if (f->name.ptr == NULL && f->type != NULL && f->type != record_ty &&
            (f->type->kind == TY_STRUCT || f->type->kind == TY_UNION)) {
            uint64_t sub_off = 0u;
            ZeusField *found = find_field_rec(f->type, name, &sub_off, depth + 1u, budget);
            if (found != NULL) {
                if (out_offset != NULL) {
                    *out_offset = f->offset + sub_off;
                }
                return found;
            }
        }
    }
    return NULL;
}

ZeusField *zeus_find_field(const ZeusType *record_ty, ZeusStr name, uint64_t *out_offset) {
    uint32_t budget = 65536u;
    return find_field_rec(record_ty, name, out_offset, 0u, &budget);
}
