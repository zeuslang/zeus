#include "frontend/parser_internal.h"
#include <inttypes.h>

ZeusExpr *make_cast(Parser *p, ZeusExpr *expr, ZeusType *target_ty) {
    if (expr == NULL || zeus_types_compatible(expr->type, target_ty)) {
        return expr;
    }
    ZeusExpr *c = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
    c->kind = EXPR_CAST;
    c->expect_hint = expr->expect_hint;
    c->loc = expr->loc;
    c->type = target_ty;
    c->cast.operand = expr;
    c->cast.is_implicit = true;
    return c;
}

void check_assign_types(Parser *p, ZeusSourceLoc loc, const ZeusType *dst,
                               const ZeusType *src, const ZeusExpr *src_expr) {
    if (dst == NULL || src == NULL) { return; }
    if (src->kind == TY_NULLPTR &&
        dst->kind != TY_PTR && dst->kind != TY_BOOL && dst->kind != TY_NULLPTR) {
        parse_error(p, loc, "cannot implicitly convert 'nullptr_t' to non-pointer type");
        return;
    }
    if (dst->kind == TY_NULLPTR && src->kind != TY_NULLPTR && !is_null_ptr_const(src_expr)) {
        parse_error(p, loc, "cannot assign non-nullptr_t expression to 'nullptr_t'");
        return;
    }
    if ((dst->kind == TY_PTR && zeus_type_is_float(src)) ||
        (zeus_type_is_float(dst) && src->kind == TY_PTR)) {
        parse_error(p, loc, "incompatible conversion between pointer and floating type");
        return;
    }
    bool dst_agg = (dst->kind == TY_STRUCT || dst->kind == TY_UNION || dst->kind == TY_VECTOR);
    bool src_agg = (src->kind == TY_STRUCT || src->kind == TY_UNION || src->kind == TY_VECTOR);
    if (dst_agg != src_agg) {
        parse_error(p, loc, "incompatible conversion between aggregate and scalar type");
        return;
    }
    if (dst_agg && src_agg) {
        ZeusType du = *dst;
        ZeusType su = *src;
        du.is_const = du.is_volatile = du.is_restrict = du.is_atomic = false;
        su.is_const = su.is_volatile = su.is_restrict = su.is_atomic = false;
        if (!zeus_types_compatible(&du, &su)) {
            parse_error(p, loc,
                        (dst->kind == TY_VECTOR || src->kind == TY_VECTOR)
                            ? "assigning incompatible vector types"
                            : "assigning incompatible struct or union types");
        }
    }
}

ZeusType *unqual_type(Parser *p, ZeusType *ty) {
    if (ty == NULL) { return NULL; }
    if (ty->kind == TY_ARRAY) {
        ZeusType *eb = unqual_type(p, ty->base);
        if (eb == ty->base && !ty->is_const && !ty->is_volatile && !ty->is_restrict && !ty->is_atomic) {
            return ty;
        }
        ZeusType *u = clone_type(p->arena, ty);
        u->base = eb;
        u->is_const = false;
        u->is_volatile = false;
        u->is_restrict = false;
        u->is_atomic = false;
        return u;
    }
    if (!ty->is_const && !ty->is_volatile && !ty->is_restrict && !ty->is_atomic) {
        return ty;
    }
    ZeusType *u = clone_type(p->arena, ty);
    u->is_const = false;
    u->is_volatile = false;
    u->is_restrict = false;
    u->is_atomic = false;
    return u;
}

ZeusExpr *decay_expr_slow(Parser *p, ZeusExpr *e) {
    if (e->type->kind == TY_ARRAY) {
        if (e->kind == EXPR_VAR && e->var != NULL && e->var->is_register) {
            parse_error(p, e->loc, "address of register variable requested");
        }
        ZeusExpr *addr = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        addr->kind = EXPR_UNARY;
        addr->loc = e->loc;
        addr->type = make_ptr_type(p, e->type->base);
        addr->unary.op = UN_ADDR;
        addr->unary.operand = e;
        addr->unary.is_decay = true;
        return addr;
    }
    return make_cast(p, e, make_ptr_type(p, e->type));
}


static ZeusType *integer_promote(Parser *p, ZeusType *ty) {
    if (!zeus_type_is_integer(ty)) {
        return unqual_type(p, ty);
    }
    if (ty->kind == TY_ENUM) {
        ZeusType *u = ty->base;
        if (u == NULL) {
            if (ty->size == 8u) {
                u = (p->target->long_size == 8u)
                        ? (ty->is_unsigned ? p->ty_ulong : p->ty_long)
                        : (ty->is_unsigned ? p->ty_ullong : p->ty_llong);
            } else {
                u = ty->is_unsigned ? p->ty_uint : p->ty_int;
            }
        }
        if (u->size < p->ty_int->size) {
            return p->ty_int;
        }
        return unqual_type(p, u);
    }
    if (ty->size < p->ty_int->size) {
        return p->ty_int;
    }
    return unqual_type(p, ty);
}

ZeusType *expr_promoted_type(Parser *p, const ZeusExpr *e) {
    if (e == NULL || e->type == NULL) {
        return p->ty_int;
    }
    if (e->kind == EXPR_MEMBER && e->member.field != NULL && e->member.field->is_bitfield) {
        uint32_t w = e->member.field->bit_width;
        uint32_t int_bits = (uint32_t)(p->ty_int->size * 8u);
        if (e->type->is_unsigned) {
            if (w < int_bits) {
                return p->ty_int;
            }
            if (w == int_bits) {
                return p->ty_uint;
            }
        } else {
            if (w <= int_bits) {
                return p->ty_int;
            }
        }
    }
    return integer_promote(p, e->type);
}

static uint8_t int_rank(ZeusTypeKind k) {
    switch (k) {
        case TY_BOOL: return 1u;
        case TY_CHAR:
        case TY_SCHAR:
        case TY_UCHAR: return 2u;
        case TY_SHORT:
        case TY_USHORT: return 3u;
        case TY_INT:
        case TY_UINT:
        case TY_ENUM: return 4u;
        case TY_LONG:
        case TY_ULONG: return 5u;
        case TY_LLONG:
        case TY_ULLONG: return 6u;
        case TY_INT128:
        case TY_UINT128: return 7u;
        default: return 0u;
    }
}

static ZeusType *usual_arith_type_promoted(Parser *p, ZeusType *a, ZeusType *b) {
    if (a == NULL) { return b != NULL ? b : p->ty_int; }
    if (b == NULL) { return a; }
    if (a->kind == b->kind &&
        (a->kind == TY_FLOAT || a->kind == TY_DOUBLE || a->kind == TY_LDOUBLE)) {
        if (p->safec_mode && a->safec != NULL && a->safec->is_distinct &&
            b->safec != NULL && b->safec->is_distinct &&
            a->safec->distinct_id == b->safec->distinct_id) {
            return unqual_type(p, a);
        }
        if (a->kind == TY_LDOUBLE) { return p->ty_ldouble; }
        if (a->kind == TY_DOUBLE) { return p->ty_double; }
        return p->ty_float;
    }
    if (a->kind == TY_LDOUBLE || b->kind == TY_LDOUBLE) {
        if (p->safec_mode && a->kind == TY_LDOUBLE && a->safec != NULL && a->safec->is_distinct) {
            return unqual_type(p, a);
        }
        if (p->safec_mode && b->kind == TY_LDOUBLE && b->safec != NULL && b->safec->is_distinct) {
            return unqual_type(p, b);
        }
        return p->ty_ldouble;
    }
    if (a->kind == TY_DOUBLE || b->kind == TY_DOUBLE) {
        if (p->safec_mode && a->kind == TY_DOUBLE && a->safec != NULL && a->safec->is_distinct) {
            return unqual_type(p, a);
        }
        if (p->safec_mode && b->kind == TY_DOUBLE && b->safec != NULL && b->safec->is_distinct) {
            return unqual_type(p, b);
        }
        return p->ty_double;
    }
    if (a->kind == TY_FLOAT || b->kind == TY_FLOAT ||
        a->kind == TY_F16 || b->kind == TY_F16) {
        if (p->safec_mode && a->kind == TY_FLOAT && a->safec != NULL && a->safec->is_distinct) {
            return unqual_type(p, a);
        }
        if (p->safec_mode && b->kind == TY_FLOAT && b->safec != NULL && b->safec->is_distinct) {
            return unqual_type(p, b);
        }
        return p->ty_float;
    }

    if (a->kind == b->kind) {
        if (p->safec_mode && (a->safec == NULL || !a->safec->is_distinct) &&
            b->safec != NULL && b->safec->is_distinct) {
            return b;
        }
        return a;
    }
    if (a->is_unsigned == b->is_unsigned) {
        return int_rank(a->kind) >= int_rank(b->kind) ? a : b;
    }
    ZeusType *u = a->is_unsigned ? a : b;
    ZeusType *s = a->is_unsigned ? b : a;
    if (int_rank(u->kind) >= int_rank(s->kind)) {
        return u;
    }
    if (s->size > u->size) {
        return s;
    }
    switch (s->kind) {
        case TY_LONG: return p->ty_ulong;
        case TY_LLONG: return p->ty_ullong;
        case TY_INT128: return p->ty_u128;
        default: return p->ty_uint;
    }
}

static ZeusType *usual_arith_type_expr(Parser *p, const ZeusExpr *a, const ZeusExpr *b) {
    ZeusType *ta = zeus_type_is_integer(a->type) ? expr_promoted_type(p, a) : a->type;
    ZeusType *tb = zeus_type_is_integer(b->type) ? expr_promoted_type(p, b) : b->type;
    return usual_arith_type_promoted(p, ta, tb);
}

static bool is_lvalue(const ZeusExpr *e) {
    if (e == NULL) { return false; }
    return e->kind == EXPR_VAR || e->kind == EXPR_GLOBAL || e->kind == EXPR_MEMBER ||
           e->kind == EXPR_COMPOUND_LIT ||
           (e->kind == EXPR_UNARY && e->unary.op == UN_DEREF);
}

/* ---------- Initializers (Positional + Designated) ---------- */

static uint32_t decode_utf8_cp(const char *s, size_t len, size_t *pos) {
    unsigned char b0 = (unsigned char)s[*pos];
    if (b0 < 0x80u) {
        (*pos)++;
        return b0;
    }
    if ((b0 & 0xe0u) == 0xc0u && *pos + 1u < len) {
        uint32_t cp = ((uint32_t)(b0 & 0x1fu) << 6) | ((uint32_t)(unsigned char)s[*pos + 1u] & 0x3fu);
        *pos += 2u;
        return cp;
    }
    if ((b0 & 0xf0u) == 0xe0u && *pos + 2u < len) {
        uint32_t cp = ((uint32_t)(b0 & 0x0fu) << 12) |
                      (((uint32_t)(unsigned char)s[*pos + 1u] & 0x3fu) << 6) |
                      ((uint32_t)(unsigned char)s[*pos + 2u] & 0x3fu);
        *pos += 3u;
        return cp;
    }
    if ((b0 & 0xf8u) == 0xf0u && *pos + 3u < len) {
        uint32_t cp = ((uint32_t)(b0 & 0x07u) << 18) |
                      (((uint32_t)(unsigned char)s[*pos + 1u] & 0x3fu) << 12) |
                      (((uint32_t)(unsigned char)s[*pos + 2u] & 0x3fu) << 6) |
                      ((uint32_t)(unsigned char)s[*pos + 3u] & 0x3fu);
        *pos += 4u;
        return cp;
    }
    (*pos)++;
    return b0;
}

static ZeusInit *parse_initializer_ex(Parser *p, ZeusType *ty, bool allow_elided);

static ZeusStr parse_concat_str_lits(Parser *p) {
    const ZeusToken *st = advance(p);
    ZeusStr text = st->text;
    while (peek(p)->kind == TOK_STR_LIT) {
        const ZeusToken *next_s = advance(p);
        size_t tot = text.len + next_s->text.len;
        char *buf = (char *)zeus_arena_alloc_aligned(p->arena, tot + 1u, 1u);
        memcpy(buf, text.ptr, text.len);
        memcpy(buf + text.len, next_s->text.ptr, next_s->text.len);
        buf[tot] = '\0';
        text = zeus_intern_n(p->interner, buf, tot);
    }
    return text;
}

static ZeusInit *parse_wide_str_initializer(Parser *p, ZeusType *ty, ZeusSourceLoc loc) {
    ZeusStr text = parse_concat_str_lits(p);
    ZeusInit *init = ZEUS_ARENA_NEW(p->arena, ZeusInit);
    init->kind = INIT_LIST;
    init->type = ty;
    init->loc = loc;
    ZeusInitItem *head = NULL;
    ZeusInitItem *tail = NULL;
    uint64_t idx = 0u;
    size_t pos = 0u;
    bool warned_excess = false;
    while (pos < text.len) {
        uint32_t cp = decode_utf8_cp(text.ptr, text.len, &pos);
        uint32_t units[2];
        uint32_t ucnt = 1u;
        if (ty->base->size == 2u && cp > 0xFFFFu && cp <= 0x10FFFFu) {
            uint32_t v = cp - 0x10000u;
            units[0] = 0xD800u + (v >> 10);
            units[1] = 0xDC00u + (v & 0x3FFu);
            ucnt = 2u;
        } else {
            units[0] = cp;
        }
        for (uint32_t ui = 0u; ui < ucnt; ui++) {
            if (!ty->is_incomplete && idx >= ty->array_len) {
                if (!warned_excess) {
                    warned_excess = true;
                    (void)zeus_diag_warnf_default(
                        p->diags, ZEUS_WARN_EXCESS_INIT, "excess-initializers", loc,
                        "initializer-string for array is too long (max %" PRIu64 " elements)",
                        ty->array_len);
                }
                break;
            }
            ZeusExpr *ce = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
            ce->kind = EXPR_INT_LIT;
            ce->loc = loc;
            ce->type = ty->base;
            ce->int_val = units[ui];
            ZeusInit *sub = ZEUS_ARENA_NEW(p->arena, ZeusInit);
            sub->kind = INIT_EXPR;
            sub->type = ty->base;
            sub->loc = loc;
            sub->expr = ce;
            ZeusInitItem *it = ZEUS_ARENA_NEW(p->arena, ZeusInitItem);
            it->offset = idx * ty->base->size;
            it->index = idx;
            it->value = sub;
            if (head == NULL) { head = it; tail = it; } else { tail->next = it; tail = it; }
            init->item_count++;
            idx++;
        }
    }
    if (ty->is_incomplete) {
        idx++;
        ty->array_len = idx;
        ty->size = idx * ty->base->size;
        ty->is_incomplete = false;
        ty->is_complete = true;
    }
    init->items = head;
    return init;
}

static ZeusInit *parse_char_str_initializer(Parser *p, ZeusType *ty, ZeusSourceLoc loc) {
    ZeusStr text = parse_concat_str_lits(p);
    if (ty->is_incomplete) {
        ty->array_len = (uint64_t)text.len + 1u;
        ty->size = ty->array_len;
        ty->is_incomplete = false;
        ty->is_complete = true;
    } else if ((uint64_t)text.len > ty->array_len) {
        (void)zeus_diag_warnf_default(
            p->diags, ZEUS_WARN_EXCESS_INIT, "excess-initializers", loc,
            "initializer-string for array of 'char' is too long (%u chars for size %" PRIu64 ")",
            (unsigned)text.len, ty->array_len);
    }
    ZeusInit *init = ZEUS_ARENA_NEW(p->arena, ZeusInit);
    init->kind = INIT_STR;
    init->type = ty;
    init->loc = loc;
    init->str_val = text;
    return init;
}

static ZeusInit *parse_elided_aggregate_init(Parser *p, ZeusType *ty, ZeusSourceLoc loc) {
    if (ty->kind == TY_STRUCT || ty->kind == TY_UNION || ty->kind == TY_VECTOR) {
        size_t saved_pos = p->pos;
        bool saved_err = p->had_error;
        size_t saved_diag = p->diags->count;
        size_t saved_err_cnt = p->diags->error_count;
        p->had_error = false;
        ZeusExpr *cand = decay_expr(p, parse_assign(p));
        if (!p->had_error && cand->type != NULL) {
            ZeusType cu = *cand->type;
            ZeusType tu = *ty;
            cu.is_const = cu.is_volatile = cu.is_restrict = cu.is_atomic = false;
            tu.is_const = tu.is_volatile = tu.is_restrict = tu.is_atomic = false;
            if (zeus_types_compatible(&cu, &tu)) {
                p->had_error = saved_err;
                ZeusInit *init = ZEUS_ARENA_NEW(p->arena, ZeusInit);
                init->kind = INIT_EXPR;
                init->type = ty;
                init->loc = loc;
                init->expr = cand;
                return init;
            }
        }
        p->pos = saved_pos;
        p->had_error = saved_err;
        p->diags->count = saved_diag;
        p->diags->error_count = saved_err_cnt;
    }
    ZeusInit *init = ZEUS_ARENA_NEW(p->arena, ZeusInit);
    init->kind = INIT_LIST;
    init->type = ty;
    init->loc = loc;
    ZeusInitItem *head = NULL;
    ZeusInitItem *tail = NULL;
    if (ty->kind == TY_ARRAY || ty->kind == TY_VECTOR) {
        for (uint64_t idx = 0u; idx < ty->array_len; idx++) {
            if (peek(p)->kind == TOK_RBRACE || peek(p)->kind == TOK_EOF) { break; }
            if (idx > 0u) {
                if (peek(p)->kind != TOK_COMMA) { break; }
                ZeusTokenKind nk = peek_at(p, 1u)->kind;
                if (nk == TOK_RBRACE || nk == TOK_DOT || nk == TOK_LBRACKET) { break; }
                (void)advance(p);
            }
            if (peek(p)->kind == TOK_RBRACE || peek(p)->kind == TOK_DOT ||
                peek(p)->kind == TOK_LBRACKET) {
                break;
            }
            ZeusInit *sub = parse_initializer_ex(p, ty->base, true);
            uint64_t it_off = 0u;
            if (!zeus_mul_u64(idx, ty->base->size, &it_off)) {
                parse_error(p, loc, "initializer offset overflow");
                break;
            }
            ZeusInitItem *it = ZEUS_ARENA_NEW(p->arena, ZeusInitItem);
            it->offset = it_off;
            it->index = idx;
            it->value = sub;
            if (head == NULL) { head = it; tail = it; } else { tail->next = it; tail = it; }
            init->item_count++;
        }
    } else {
        ZeusField *f = ty->fields;
        bool first_f = true;
        while (f != NULL && peek(p)->kind != TOK_RBRACE && peek(p)->kind != TOK_EOF) {
            if (f->is_bitfield && f->name.ptr == NULL) {
                f = (ty->kind == TY_STRUCT) ? f->next : NULL;
                continue;
            }
            if (!first_f) {
                if (peek(p)->kind != TOK_COMMA) { break; }
                ZeusTokenKind nk = peek_at(p, 1u)->kind;
                if (nk == TOK_RBRACE || nk == TOK_DOT || nk == TOK_LBRACKET) { break; }
                (void)advance(p);
            }
            if (peek(p)->kind == TOK_RBRACE || peek(p)->kind == TOK_DOT ||
                peek(p)->kind == TOK_LBRACKET) {
                break;
            }
            first_f = false;
            ZeusType *fty = f->type;
            if (fty->kind == TY_ARRAY && fty->is_incomplete) {
                fty = clone_type(p->arena, fty);
            }
            ZeusInit *sub = parse_initializer_ex(p, fty, true);
            ZeusInitItem *it = ZEUS_ARENA_NEW(p->arena, ZeusInitItem);
            it->offset = f->offset;
            it->field = f;
            it->value = sub;
            if (head == NULL) { head = it; tail = it; } else { tail->next = it; tail = it; }
            init->item_count++;
            f = (ty->kind == TY_STRUCT) ? f->next : NULL;
        }
    }
    init->items = head;
    return init;
}

static ZeusInit *parse_initializer_ex_impl(Parser *p, ZeusType *ty, bool allow_elided);

static ZeusInit *parse_initializer_ex(Parser *p, ZeusType *ty, bool allow_elided) {
    if (p->parse_depth >= 128u) {
        ZeusSourceLoc loc = tok_loc(p, peek(p));
        parse_error(p, loc, "maximum initializer nesting depth exceeded");
        ZeusInit *empty = ZEUS_ARENA_NEW(p->arena, ZeusInit);
        empty->kind = INIT_LIST;
        empty->type = ty;
        empty->loc = loc;
        return empty;
    }
    p->parse_depth++;
    ZeusInit *res = parse_initializer_ex_impl(p, ty, allow_elided);
    p->parse_depth--;
    return res;
}

/* Check for optional parenthesized string literal(s): `("foo")` or `(("a" "b"))` */
static bool peek_paren_str_lit(const Parser *p, size_t *out_parens, uint8_t *out_suffix) {
    size_t pos = p->pos;
    size_t parens = 0u;
    while (pos < p->count && p->tokens[pos].kind == TOK_LPAREN) {
        parens++;
        pos++;
    }
    if (pos >= p->count || p->tokens[pos].kind != TOK_STR_LIT) {
        return false;
    }
    uint8_t sfx = p->tokens[pos].int_suffix;
    while (pos < p->count && p->tokens[pos].kind == TOK_STR_LIT) {
        if (p->tokens[pos].int_suffix != 0u) { sfx = p->tokens[pos].int_suffix; }
        pos++;
    }
    for (size_t k = 0u; k < parens; k++) {
        if (pos >= p->count || p->tokens[pos].kind != TOK_RPAREN) {
            return false;
        }
        pos++;
    }
    if (out_parens != NULL) { *out_parens = parens; }
    if (out_suffix != NULL) { *out_suffix = sfx; }
    return true;
}

static ZeusInit *parse_initializer_ex_impl(Parser *p, ZeusType *ty, bool allow_elided) {
    ZeusSourceLoc loc = tok_loc(p, peek(p));

    /* Wide string literal initializing wchar_t / char16_t / char32_t array: `wchar_t s[] = L"...";` */
    size_t str_parens = 0u;
    uint8_t str_sfx = 0u;
    if (ty->kind == TY_ARRAY &&
        (ty->base->kind == TY_INT || ty->base->kind == TY_UINT ||
         ty->base->kind == TY_USHORT || ty->base->kind == TY_SHORT) &&
        peek_paren_str_lit(p, &str_parens, &str_sfx) && str_sfx != 0u) {
        for (size_t k = 0u; k < str_parens; k++) { (void)advance(p); }
        ZeusInit *res = parse_wide_str_initializer(p, ty, loc);
        for (size_t k = 0u; k < str_parens; k++) { (void)expect(p, TOK_RPAREN, "')'"); }
        return res;
    }

    /* String literal (optionally parenthesized) initializing char array: `char s[] = ("hello");` */
    if (ty->kind == TY_ARRAY &&
        (ty->base->kind == TY_CHAR || ty->base->kind == TY_SCHAR || ty->base->kind == TY_UCHAR) &&
        peek_paren_str_lit(p, &str_parens, &str_sfx)) {
        for (size_t k = 0u; k < str_parens; k++) { (void)advance(p); }
        ZeusInit *res = parse_char_str_initializer(p, ty, loc);
        for (size_t k = 0u; k < str_parens; k++) { (void)expect(p, TOK_RPAREN, "')'"); }
        return res;
    }

    bool has_brace = match(p, TOK_LBRACE);
    /* C11 6.7.9p14-15: brace-enclosed (optionally parenthesized) string literal initializing array */
    if (has_brace && ty->kind == TY_ARRAY && peek_paren_str_lit(p, &str_parens, &str_sfx) &&
        ((ty->base->kind == TY_CHAR || ty->base->kind == TY_SCHAR || ty->base->kind == TY_UCHAR) ||
         ((ty->base->kind == TY_INT || ty->base->kind == TY_UINT ||
           ty->base->kind == TY_SHORT || ty->base->kind == TY_USHORT) &&
          str_sfx != 0u))) {
        size_t save_pos = p->pos;
        for (size_t k = 0u; k < str_parens && p->pos < p->count; k++) { p->pos++; }
        while (p->pos < p->count && p->tokens[p->pos].kind == TOK_STR_LIT) {
            p->pos++;
        }
        for (size_t k = 0u; k < str_parens && p->pos < p->count; k++) { p->pos++; }
        if (p->pos < p->count && p->tokens[p->pos].kind == TOK_COMMA) {
            p->pos++;
        }
        bool is_braced_str = (p->pos < p->count && p->tokens[p->pos].kind == TOK_RBRACE);
        p->pos = save_pos;
        if (is_braced_str) {
            ZeusInit *str_init = parse_initializer_ex(p, ty, false);
            (void)match(p, TOK_COMMA);
            (void)expect(p, TOK_RBRACE, "'}'");
            return str_init;
        }
    }
    if (!has_brace) {
        /* C11 6.7.9p17-20: brace-elided sub-aggregate initializer inside an outer `{ ... }` */
        if (allow_elided &&
            ((ty->kind == TY_ARRAY && !ty->is_incomplete) ||
             ty->kind == TY_VECTOR || ty->kind == TY_STRUCT || ty->kind == TY_UNION)) {
            return parse_elided_aggregate_init(p, ty, loc);
        }
        ZeusExpr *e = decay_expr(p, parse_assign(p));
        check_assign_types(p, loc, ty, e->type, e);
        if (zeus_type_is_scalar(ty)) {
            e = make_cast(p, e, ty);
        }
        ZeusInit *init = ZEUS_ARENA_NEW(p->arena, ZeusInit);
        init->kind = INIT_EXPR;
        init->type = ty;
        init->loc = loc;
        init->expr = e;
        return init;
    }

    /* C23 6.7.10: empty universal initializer `{}` for scalars -> zero / null initialized */
    if (p->c23_mode && zeus_type_is_scalar(ty) && peek(p)->kind == TOK_RBRACE) {
        (void)advance(p);
        ZeusExpr *z = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        z->loc = loc;
        z->type = unqual_type(p, ty);
        if (zeus_type_is_float(ty)) {
            z->kind = EXPR_FLOAT_LIT;
            z->float_val = 0.0;
        } else {
            z->kind = EXPR_INT_LIT;
            z->int_val = 0u;
        }
        ZeusInit *zinit = ZEUS_ARENA_NEW(p->arena, ZeusInit);
        zinit->kind = INIT_EXPR;
        zinit->type = ty;
        zinit->loc = loc;
        zinit->expr = z;
        return zinit;
    }

    ZeusInit *init = ZEUS_ARENA_NEW(p->arena, ZeusInit);
    init->kind = INIT_LIST;
    init->type = ty;
    init->loc = loc;

    ZeusInitItem *head = NULL;
    ZeusInitItem *tail = NULL;

    /* C11 6.7.9p17-22 current-object cursor stack for multi-level designators & carry-over */
    typedef struct InitFrame {
        ZeusType *ty;
        uint64_t base_off;
        uint64_t idx;
        ZeusField *field;
    } InitFrame;

    InitFrame stack[32];
    uint32_t depth = 1u;
    stack[0].ty = ty;
    stack[0].base_off = 0u;
    stack[0].idx = 0u;
    stack[0].field = (ty->kind == TY_STRUCT || ty->kind == TY_UNION) ? ty->fields : NULL;
    typedef struct ActiveUnionRec {
        uint64_t off;
        uint64_t size;
        const ZeusField *field;
    } ActiveUnionRec;
    ActiveUnionRec active_unions[16];
    uint32_t active_union_cnt = 0u;
    uint64_t max_idx = 0u;
    bool warned_excess = false;

    while (peek(p)->kind != TOK_RBRACE && peek(p)->kind != TOK_EOF) {
        ZeusSourceLoc elem_loc = tok_loc(p, peek(p));
        uint64_t item_off = 0u;
        ZeusType *elem_ty = ty;
        ZeusField *item_field = NULL;
        uint64_t item_index = 0u;
        uint64_t range_count = 1u;
        uint64_t range_stride = 0u;
        bool item_valid = true;
        bool item_excess = false;

        if (peek(p)->kind == TOK_DOT || peek(p)->kind == TOK_LBRACKET) {
            /* Reset cursor to root aggregate and descend along designator chain */
            depth = 1u;
            stack[0].ty = ty;
            stack[0].base_off = 0u;
            stack[0].idx = 0u;
            stack[0].field = (ty->kind == TY_STRUCT || ty->kind == TY_UNION) ? ty->fields : NULL;

            ZeusType *cur_t = ty;
            uint64_t off_acc = 0u;
            ZeusField *last_f = NULL;
            uint64_t last_i = 0u;
            bool desig_ok = true;

            while (peek(p)->kind == TOK_DOT || peek(p)->kind == TOK_LBRACKET) {
                if (match(p, TOK_DOT)) {
                    if (peek(p)->kind != TOK_IDENT) {
                        parse_error(p, tok_loc(p, peek(p)), "expected member name in designator");
                        desig_ok = false;
                        break;
                    }
                    ZeusStr fname = advance(p)->text;
                    /* Descend through anonymous struct/union members if needed */
                    bool found = false;
                    while (cur_t != NULL && (cur_t->kind == TY_STRUCT || cur_t->kind == TY_UNION)) {
                        ZeusField *direct = NULL;
                        for (ZeusField *f = cur_t->fields; f != NULL; f = f->next) {
                            if (f->name.ptr == fname.ptr) {
                                direct = f;
                                break;
                            }
                        }
                        if (direct != NULL) {
                            if (!zeus_add_u64(off_acc, direct->offset, &off_acc)) {
                                parse_error(p, loc, "initializer offset overflow");
                                desig_ok = false;
                                break;
                            }
                            stack[depth - 1u].field = direct;
                            cur_t = direct->type;
                            last_f = direct;
                            found = true;
                            if (peek(p)->kind == TOK_DOT || peek(p)->kind == TOK_LBRACKET) {
                                if (depth < 32u) {
                                    stack[depth].ty = cur_t;
                                    stack[depth].base_off = off_acc;
                                    stack[depth].idx = 0u;
                                    stack[depth].field =
                                        (cur_t->kind == TY_STRUCT || cur_t->kind == TY_UNION)
                                            ? cur_t->fields : NULL;
                                    depth++;
                                }
                            }
                            break;
                        }
                        /* Search inside anonymous nested struct/union */
                        ZeusField *anon_f = NULL;
                        for (ZeusField *f = cur_t->fields; f != NULL; f = f->next) {
                            if (f->name.ptr == NULL &&
                                (f->type->kind == TY_STRUCT || f->type->kind == TY_UNION)) {
                                uint64_t sub_off = 0u;
                                if (zeus_find_field(f->type, fname, &sub_off) != NULL) {
                                    anon_f = f;
                                    break;
                                }
                            }
                        }
                        if (anon_f == NULL) { break; }
                        if (!zeus_add_u64(off_acc, anon_f->offset, &off_acc)) {
                            parse_error(p, loc, "initializer offset overflow");
                            desig_ok = false;
                            break;
                        }
                        stack[depth - 1u].field = anon_f;
                        cur_t = anon_f->type;
                        if (depth < 32u) {
                            stack[depth].ty = cur_t;
                            stack[depth].base_off = off_acc;
                            stack[depth].idx = 0u;
                            stack[depth].field = cur_t->fields;
                            depth++;
                        }
                    }
                    if (!desig_ok) {
                        break;
                    }
                    if (!found) {
                        zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, tok_loc(p, peek(p)),
                                       "no member named '%s' in designated initializer", fname.ptr);
                        p->had_error = true;
                        desig_ok = false;
                        break;
                    }
                } else if (match(p, TOK_LBRACKET)) {
                    int64_t idx = 0;
                    (void)parse_const_int_expr(p, &idx);
                    int64_t hi_idx = idx;
                    if (match(p, TOK_ELLIPSIS)) {
                        (void)parse_const_int_expr(p, &hi_idx);
                    }
                    (void)expect(p, TOK_RBRACKET, "']'");
                    if ((cur_t->kind != TY_ARRAY && cur_t->kind != TY_VECTOR) ||
                        cur_t->base == NULL || idx < 0 || hi_idx < idx ||
                        ((uint64_t)hi_idx - (uint64_t)idx) > 65536u ||
                        (!cur_t->is_incomplete && (uint64_t)hi_idx >= cur_t->array_len)) {
                        parse_error(p, loc, "invalid array designator");
                        desig_ok = false;
                        break;
                    }
                    uint64_t elem_off = 0u;
                    uint64_t hi_end_bytes = 0u;
                    uint64_t new_off = 0u;
                    if (!zeus_mul_u64((uint64_t)idx, cur_t->base->size, &elem_off) ||
                        !zeus_mul_u64((uint64_t)hi_idx + 1u, cur_t->base->size, &hi_end_bytes) ||
                        !zeus_add_u64(off_acc, elem_off, &new_off)) {
                        parse_error(p, loc, "array designator offset overflows 64-bit range");
                        desig_ok = false;
                        break;
                    }
                    (void)hi_end_bytes;
                    stack[depth - 1u].idx = (uint64_t)hi_idx;
                    if (depth == 1u && (uint64_t)hi_idx + 1u > max_idx) {
                        max_idx = (uint64_t)hi_idx + 1u;
                    }
                    if (hi_idx > idx) {
                        range_count = ((uint64_t)hi_idx - (uint64_t)idx) + 1u;
                        range_stride = cur_t->base->size;
                    }
                    off_acc = new_off;
                    last_i = (uint64_t)idx;
                    cur_t = cur_t->base;
                    last_f = NULL;
                    if (peek(p)->kind == TOK_DOT || peek(p)->kind == TOK_LBRACKET) {
                        if (depth < 32u) {
                            stack[depth].ty = cur_t;
                            stack[depth].base_off = off_acc;
                            stack[depth].idx = 0u;
                            stack[depth].field =
                                (cur_t->kind == TY_STRUCT || cur_t->kind == TY_UNION)
                                    ? cur_t->fields : NULL;
                            depth++;
                        }
                    }
                }
            }
            (void)expect(p, TOK_ASSIGN, "'='");
            if (desig_ok) {
                item_off = off_acc;
                elem_ty = cur_t;
                if (elem_ty != NULL && elem_ty->kind == TY_ARRAY && elem_ty->is_incomplete) {
                    elem_ty = clone_type(p->arena, elem_ty);
                }
                item_field = last_f;
                item_index = last_i;
            } else {
                item_valid = false;
            }
        } else if (depth > 0u) {
            InitFrame *fr = &stack[depth - 1u];
            if (fr->ty->kind == TY_ARRAY || fr->ty->kind == TY_VECTOR) {
                item_index = fr->idx;
                if (!fr->ty->is_incomplete && item_index >= fr->ty->array_len) {
                    item_valid = false;
                    item_excess = true;
                } else {
                    if (depth == 1u && fr->idx + 1u > max_idx) {
                        max_idx = fr->idx + 1u;
                    }
                    uint64_t elem_off = 0u;
                    if (!zeus_mul_u64(item_index, fr->ty->base->size, &elem_off) ||
                        !zeus_add_u64(fr->base_off, elem_off, &item_off)) {
                        parse_error(p, loc, "initializer offset overflow");
                        item_valid = false;
                    }
                }
                elem_ty = fr->ty->base;
            } else if (fr->ty->kind == TY_STRUCT || fr->ty->kind == TY_UNION) {
                while (fr->field != NULL && fr->field->is_bitfield && fr->field->name.ptr == NULL) {
                    fr->field = (fr->ty->kind == TY_STRUCT) ? fr->field->next : NULL;
                }
                if (fr->field != NULL) {
                    item_field = fr->field;
                    if (!zeus_add_u64(fr->base_off, fr->field->offset, &item_off)) {
                        parse_error(p, loc, "initializer offset overflow");
                        item_valid = false;
                    }
                    elem_ty = fr->field->type;
                    if (elem_ty->kind == TY_ARRAY && elem_ty->is_incomplete) {
                        elem_ty = clone_type(p->arena, elem_ty);
                    }
                } else {
                    item_valid = false;
                    item_excess = true;
                }
            }
        } else {
            item_valid = false;
            item_excess = true;
        }

        if (item_excess && !warned_excess) {
            warned_excess = true;
            if (ty->kind == TY_ARRAY) {
                (void)zeus_diag_warnf_default(
                    p->diags, ZEUS_WARN_EXCESS_INIT, "excess-initializers", elem_loc,
                    "excess elements in array initializer (bound is %" PRIu64 ")",
                    ty->array_len);
            } else if (ty->kind == TY_STRUCT) {
                (void)zeus_diag_warnf_default(
                    p->diags, ZEUS_WARN_EXCESS_INIT, "excess-initializers", elem_loc,
                    "excess elements in struct initializer");
            } else if (ty->kind == TY_UNION) {
                (void)zeus_diag_warnf_default(
                    p->diags, ZEUS_WARN_EXCESS_INIT, "excess-initializers", elem_loc,
                    "excess elements in union initializer");
            } else if (ty->kind == TY_VECTOR) {
                (void)zeus_diag_warnf_default(
                    p->diags, ZEUS_WARN_EXCESS_INIT, "excess-initializers", elem_loc,
                    "excess elements in vector initializer");
            } else {
                (void)zeus_diag_warnf_default(
                    p->diags, ZEUS_WARN_EXCESS_INIT, "excess-initializers", elem_loc,
                    "excess elements in scalar initializer");
            }
        }

        ZeusInit *sub = parse_initializer_ex(p, elem_ty, true);
        /* C11 6.7.9p19: switching active member of any top-level or nested union clears prior init */
        for (uint32_t ui = 0u; ui < depth; ui++) {
            if (stack[ui].ty == NULL || stack[ui].ty->kind != TY_UNION ||
                stack[ui].field == NULL) {
                continue;
            }
            uint64_t u_off = stack[ui].base_off;
            uint64_t u_sz = stack[ui].ty->size;
            const ZeusField *uf = stack[ui].field;
            bool found_u = false;
            for (uint32_t ai = 0u; ai < active_union_cnt; ai++) {
                if (active_unions[ai].off == u_off && active_unions[ai].size == u_sz) {
                    found_u = true;
                    if (active_unions[ai].field != uf) {
                        uint64_t u_end = u_off + u_sz;
                        ZeusInitItem *prev = NULL;
                        ZeusInitItem *cur = head;
                        while (cur != NULL) {
                            ZeusInitItem *nxt = cur->next;
                            bool inside = (ui == 0u && ty->kind == TY_UNION) ||
                                          (u_sz > 0u && cur->offset >= u_off && cur->offset < u_end);
                            if (inside) {
                                if (prev == NULL) { head = nxt; }
                                else { prev->next = nxt; }
                                if (tail == cur) { tail = prev; }
                                if (init->item_count > 0u) { init->item_count--; }
                            } else {
                                prev = cur;
                            }
                            cur = nxt;
                        }
                        /* Drop nested union records inside this union range */
                        for (uint32_t aj = 0u; aj < active_union_cnt; ) {
                            if (aj != ai && u_sz > 0u &&
                                active_unions[aj].off >= u_off &&
                                active_unions[aj].off < u_end &&
                                active_unions[aj].size <= u_sz) {
                                active_unions[aj] = active_unions[--active_union_cnt];
                                if (ai == active_union_cnt) { ai = aj; }
                            } else {
                                aj++;
                            }
                        }
                        active_unions[ai].field = uf;
                    }
                    break;
                }
            }
            if (!found_u && active_union_cnt < 16u) {
                active_unions[active_union_cnt].off = u_off;
                active_unions[active_union_cnt].size = u_sz;
                active_unions[active_union_cnt].field = uf;
                active_union_cnt++;
            }
        }
        if (item_valid) {
            for (uint64_t ri = 0u; ri < range_count; ri++) {
                uint64_t roff = 0u;
                uint64_t it_off = 0u;
                if (!zeus_mul_u64(ri, range_stride, &roff) ||
                    !zeus_add_u64(item_off, roff, &it_off)) {
                    parse_error(p, loc, "initializer range offset overflow");
                    break;
                }
                ZeusInitItem *it = ZEUS_ARENA_NEW(p->arena, ZeusInitItem);
                it->offset = it_off;
                it->field = item_field;
                it->index = item_index + ri;
                it->value = sub;
                if (head == NULL) { head = it; tail = it; }
                else { tail->next = it; tail = it; }
                init->item_count++;
            }
        }

        /* Advance cursor to the next subobject in current-object order (C11 6.7.9p17) */
        while (depth > 0u) {
            InitFrame *fr = &stack[depth - 1u];
            if (fr->ty->kind == TY_ARRAY || fr->ty->kind == TY_VECTOR) {
                fr->idx++;
                if (fr->ty->is_incomplete || fr->idx < fr->ty->array_len) {
                    break;
                }
                depth--;
            } else if (fr->ty->kind == TY_STRUCT) {
                if (fr->field != NULL) {
                    fr->field = fr->field->next;
                    while (fr->field != NULL && fr->field->is_bitfield &&
                           fr->field->name.ptr == NULL) {
                        fr->field = fr->field->next;
                    }
                }
                if (fr->field != NULL) {
                    break;
                }
                depth--;
            } else {
                /* TY_UNION or scalar: finishes after 1 element */
                depth--;
            }
        }

        if (!match(p, TOK_COMMA)) {
            break;
        }
    }
    (void)expect(p, TOK_RBRACE, "'}'");

    if (ty->kind == TY_ARRAY && ty->is_incomplete) {
        ty->array_len = max_idx;
        if (!zeus_mul_u64(ty->base->size, max_idx, &ty->size)) {
            parse_error(p, loc, "completed array size overflow");
        }
        ty->is_incomplete = false;
        ty->is_complete = true;
    }

    init->items = head;
    return init;
}

ZeusInit *parse_initializer(Parser *p, ZeusType *ty) {
    return parse_initializer_ex(p, ty, false);
}

/* ---------- Expression Parser ---------- */

static ZeusType *int_literal_type(Parser *p, const ZeusToken *tok) {
    bool is_u = (tok->int_suffix & INT_SUF_U) != 0u;
    bool is_l = (tok->int_suffix & INT_SUF_L) != 0u;
    bool is_ll = (tok->int_suffix & INT_SUF_LL) != 0u;
    uint64_t v = tok->int_val;

    if (is_ll) {
        return (is_u || v > (uint64_t)INT64_MAX) ? p->ty_ullong : p->ty_llong;
    }
    if (is_l) {
        if (p->target->long_size == 8u) {
            return (is_u || v > (uint64_t)INT64_MAX) ? p->ty_ulong : p->ty_long;
        }
        if (is_u) { return v > UINT32_MAX ? p->ty_ullong : p->ty_ulong; }
        if (v <= (uint64_t)INT32_MAX) { return p->ty_long; }
        if (tok->is_hex_or_oct && v <= UINT32_MAX) { return p->ty_ulong; }
        return v <= (uint64_t)INT64_MAX ? p->ty_llong : p->ty_ullong;
    }
    if (is_u) {
        if (v <= UINT32_MAX) { return p->ty_uint; }
        return p->target->long_size == 8u ? p->ty_ulong : p->ty_ullong;
    }
    if (v <= (uint64_t)INT32_MAX) { return p->ty_int; }
    if (tok->is_hex_or_oct && v <= UINT32_MAX) { return p->ty_uint; }
    if (v <= (uint64_t)INT64_MAX) {
        return p->target->long_size == 8u ? p->ty_long : p->ty_llong;
    }
    return p->target->long_size == 8u ? p->ty_ulong : p->ty_ullong;
}

static ZeusExpr *parse_generic(Parser *p) {
    ZeusSourceLoc loc = tok_loc(p, advance(p)); /* _Generic */
    (void)expect(p, TOK_LPAREN, "'('");
    ZeusExpr *ctrl = parse_assign(p);
    ZeusType *ctrl_ty = ctrl->type;
    if (ctrl_ty->kind == TY_ARRAY) {
        ctrl_ty = make_ptr_type(p, ctrl_ty->base);
    } else if (ctrl_ty->kind == TY_FUNC) {
        ctrl_ty = make_ptr_type(p, ctrl_ty);
    } else if (ctrl_ty->is_const || ctrl_ty->is_volatile || ctrl_ty->is_restrict || ctrl_ty->is_atomic) {
        /* C11 6.5.1.1p2: lvalue conversion drops top-level qualifiers including _Atomic */
        ctrl_ty = unqual_type(p, ctrl_ty);
    }
    (void)expect(p, TOK_COMMA, "','");

    ZeusExpr *matched = NULL;
    ZeusExpr *def_expr = NULL;
    bool has_default = false;
    ZeusType *seen_types[64];
    uint32_t seen_count = 0u;
    while (peek(p)->kind != TOK_RPAREN && peek(p)->kind != TOK_EOF) {
        ZeusSourceLoc aloc = tok_loc(p, peek(p));
        if (match(p, TOK_KW_DEFAULT)) {
            if (has_default) {
                parse_error(p, aloc, "duplicate default generic association");
            }
            has_default = true;
            (void)expect(p, TOK_COLON, "':'");
            def_expr = parse_assign(p);
        } else {
            ZeusType *assoc_ty = parse_type_name(p);
            if (assoc_ty->kind == TY_FUNC || assoc_ty->kind == TY_VOID || assoc_ty->is_incomplete) {
                parse_error(p, aloc, "type in _Generic association must be a complete object type");
            }
            for (uint32_t si = 0u; si < seen_count; si++) {
                if (zeus_types_compatible(seen_types[si], assoc_ty)) {
                    parse_error(p, aloc, "duplicate type in _Generic association");
                    break;
                }
            }
            if (seen_count < ZEUS_ARRAY_LEN(seen_types)) {
                seen_types[seen_count++] = assoc_ty;
            }
            (void)expect(p, TOK_COLON, "':'");
            ZeusExpr *val = parse_assign(p);
            if (matched == NULL && zeus_types_compatible(ctrl_ty, assoc_ty)) {
                matched = val;
            }
        }
        if (!match(p, TOK_COMMA)) {
            break;
        }
    }
    (void)expect(p, TOK_RPAREN, "')'");

    if (matched != NULL) { return matched; }
    if (def_expr != NULL) { return def_expr; }
    parse_error(p, loc, "no matching type in _Generic selection");
    ZeusExpr *err = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
    err->kind = EXPR_INT_LIT;
    err->loc = loc;
    err->type = p->ty_int;
    return err;
}

static ZeusExpr *parse_primary(Parser *p) {
    const ZeusToken *t = peek(p);
    if (!enter_depth(p)) {
        ZeusExpr *err = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        err->kind = EXPR_INT_LIT;
        err->type = p->ty_int;
        return err;
    }

    ZeusExpr *e = NULL;
    if (t->kind == TOK_KW_GENERIC) {
        e = parse_generic(p);
    } else if (t->kind == TOK_KW_TRUE || t->kind == TOK_KW_FALSE) {
        bool bv = (t->kind == TOK_KW_TRUE);
        (void)advance(p);
        e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        e->kind = EXPR_INT_LIT;
        e->loc = tok_loc(p, t);
        e->type = p->ty_bool;
        e->int_val = bv ? 1u : 0u;
    } else if (t->kind == TOK_KW_NULLPTR) {
        (void)advance(p);
        e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        e->kind = EXPR_INT_LIT;
        e->loc = tok_loc(p, t);
        e->type = p->ty_nullptr;
        e->int_val = 0u;
    } else if (t->kind == TOK_INT_LIT || t->kind == TOK_CHAR_LIT) {
        (void)advance(p);
        e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        e->kind = EXPR_INT_LIT;
        e->loc = tok_loc(p, t);
        if (t->kind == TOK_CHAR_LIT) {
            uint64_t cv = t->int_val;
            if (t->int_suffix == 0u && cv <= 0xffu && p->target->char_is_signed) {
                cv = (uint64_t)(int64_t)(int8_t)(uint8_t)cv;
            }
            e->int_val = cv;
            e->type = (t->int_suffix == 1u)
                          ? (p->target->wchar_size == 2u ? p->ty_ushort
                             : (p->target->wchar_is_signed ? p->ty_int : p->ty_uint))
                      : (t->int_suffix == 2u) ? p->ty_ushort
                      : (t->int_suffix == 3u) ? p->ty_uint
                      : p->ty_int;
        } else {
            e->int_val = t->int_val;
            e->type = int_literal_type(p, t);
        }
    } else if (t->kind == TOK_FLOAT_LIT) {
        (void)advance(p);
        e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        e->kind = EXPR_FLOAT_LIT;
        e->loc = tok_loc(p, t);
        e->float_val = t->float_val;
        e->type = t->is_float32 ? p->ty_float : (t->int_suffix != 0u ? p->ty_ldouble : p->ty_double);
    } else if (t->kind == TOK_STR_LIT) {
        (void)advance(p);
        uint8_t str_kind = t->int_suffix;
        ZeusStr text = t->text;
        if (peek(p)->kind == TOK_STR_LIT) {
            size_t total = text.len;
            size_t look = 0u;
            while (peek_at(p, look)->kind == TOK_STR_LIT) {
                total += peek_at(p, look)->text.len;
                look++;
            }
            char *joined = (char *)zeus_arena_alloc_aligned(p->arena, total + 1u, 1u);
            memcpy(joined, text.ptr, text.len);
            size_t off = text.len;
            while (peek(p)->kind == TOK_STR_LIT) {
                const ZeusToken *ns = advance(p);
                if (ns->int_suffix != 0u) { str_kind = ns->int_suffix; }
                memcpy(joined + off, ns->text.ptr, ns->text.len);
                off += ns->text.len;
            }
            joined[off] = '\0';
            text = zeus_intern_n(p->interner, joined, off);
        }
        e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        e->kind = EXPR_STR_LIT;
        e->loc = tok_loc(p, t);
        if (str_kind != 0u) {
            /* Wide/Unicode string literal (L"...", u"...", U"...") encoded as target-width elements */
            ZeusType *elem_ty = (str_kind == 1u)
                                   ? (p->target->wchar_size == 2u ? p->ty_ushort
                                      : (p->target->wchar_is_signed ? p->ty_int : p->ty_uint))
                                   : (str_kind == 2u ? p->ty_ushort : p->ty_uint);
            size_t elem_sz = (size_t)elem_ty->size;
            size_t max_bytes = (text.len + 1u) * elem_sz;
            uint8_t *wbuf = (uint8_t *)zeus_arena_alloc_aligned(p->arena, max_bytes, 1u);
            size_t wlen = 0u;
            size_t pos = 0u;
            while (pos < text.len) {
                uint32_t cp = decode_utf8_cp(text.ptr, text.len, &pos);
                if (elem_sz == 2u && cp > 0xFFFFu && cp <= 0x10FFFFu) {
                    uint32_t v = cp - 0x10000u;
                    uint32_t hi = 0xD800u + (v >> 10);
                    uint32_t lo = 0xDC00u + (v & 0x3FFu);
                    wbuf[wlen++] = (uint8_t)(hi & 0xffu);
                    wbuf[wlen++] = (uint8_t)((hi >> 8) & 0xffu);
                    wbuf[wlen++] = (uint8_t)(lo & 0xffu);
                    wbuf[wlen++] = (uint8_t)((lo >> 8) & 0xffu);
                } else {
                    for (size_t b = 0u; b < elem_sz; b++) {
                        wbuf[wlen++] = (uint8_t)((cp >> (b * 8u)) & 0xffu);
                    }
                }
            }
            /* Append (elem_sz - 1) zero bytes so intern_rodata_string's +1 NUL yields full elem_sz NUL */
            for (size_t b = 1u; b < elem_sz; b++) {
                wbuf[wlen++] = 0u;
            }
            e->str_val = zeus_intern_n(p->interner, (const char *)wbuf, wlen);
            e->type = make_ptr_type(p, elem_ty);
        } else {
            e->str_val = text;
            e->type = make_ptr_type(p, p->ty_char);
        }
    } else if (t->kind == TOK_IDENT && t->text.ptr != NULL &&
               t->text.ptr[0] == '_' && t->text.ptr[1] == '_' &&
               (tok_is_ident_str(t, "__func__") || tok_is_ident_str(t, "__FUNCTION__") ||
                tok_is_ident_str(t, "__PRETTY_FUNCTION__"))) {
        (void)advance(p);
        ZeusStr fname = p->cur_func != NULL ? p->cur_func->name : zeus_intern(p->interner, "");
        e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        e->kind = EXPR_STR_LIT;
        e->loc = tok_loc(p, t);
        e->str_val = fname;
        e->type = make_ptr_type(p, p->ty_char);
    } else if (t->kind == TOK_IDENT && t->text.ptr != NULL &&
               t->text.ptr[0] == '_' && t->text.ptr[1] == '_' &&
               tok_is_ident_str(t, "__builtin_offsetof")) {
        (void)advance(p);
        (void)expect(p, TOK_LPAREN, "'('");
        ZeusType *ty = parse_type_name(p);
        (void)expect(p, TOK_COMMA, "','");
        uint64_t off = 0u;
        ZeusType *cur = ty;
        for (;;) {
            if (peek(p)->kind != TOK_IDENT) {
                parse_error(p, tok_loc(p, peek(p)), "expected field name in offsetof");
                break;
            }
            ZeusStr fname = advance(p)->text;
            uint64_t foff = 0u;
            ZeusField *f = zeus_find_field(cur, fname, &foff);
            if (f == NULL) {
                zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, tok_loc(p, t),
                               "no member '%s' in offsetof", fname.ptr);
                p->had_error = true;
                break;
            }
            off += foff;
            cur = f->type;
            if (match(p, TOK_DOT)) {
                continue;
            }
            if (match(p, TOK_LBRACKET)) {
                int64_t idx = 0;
                (void)parse_const_int_expr(p, &idx);
                (void)expect(p, TOK_RBRACKET, "']'");
                if (cur->kind == TY_ARRAY && idx >= 0) {
                    off += (uint64_t)idx * cur->base->size;
                    cur = cur->base;
                }
                if (match(p, TOK_DOT)) {
                    continue;
                }
            }
            break;
        }
        (void)expect(p, TOK_RPAREN, "')'");
        e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        e->kind = EXPR_INT_LIT;
        e->loc = tok_loc(p, t);
        e->type = get_size_t_type(p);
        e->int_val = off;
    } else if (t->kind == TOK_IDENT && t->text.ptr != NULL &&
               t->text.ptr[0] == '_' && t->text.ptr[1] == '_' &&
               tok_is_ident_str(t, "__builtin_types_compatible_p")) {
        (void)advance(p);
        (void)expect(p, TOK_LPAREN, "'('");
        ZeusType *t1 = parse_type_name(p);
        (void)expect(p, TOK_COMMA, "','");
        ZeusType *t2 = parse_type_name(p);
        (void)expect(p, TOK_RPAREN, "')'");
        ZeusType u1 = *t1;
        ZeusType u2 = *t2;
        u1.is_const = u1.is_volatile = u1.is_restrict = u1.is_atomic = false;
        u2.is_const = u2.is_volatile = u2.is_restrict = u2.is_atomic = false;
        e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        e->kind = EXPR_INT_LIT;
        e->loc = tok_loc(p, t);
        e->type = p->ty_int;
        e->int_val = zeus_types_compatible(&u1, &u2) ? 1u : 0u;
    } else if (t->kind == TOK_IDENT && t->text.ptr != NULL &&
               t->text.ptr[0] == '_' && t->text.ptr[1] == '_' &&
               tok_is_ident_str(t, "__builtin_constant_p")) {
        (void)advance(p);
        (void)expect(p, TOK_LPAREN, "'('");
        ZeusExpr *sub = parse_assign(p);
        (void)expect(p, TOK_RPAREN, "')'");
        e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        e->kind = EXPR_INT_LIT;
        e->loc = tok_loc(p, t);
        e->type = p->ty_int;
        e->int_val = zeus_expr_is_constant(sub) ? 1u : 0u;
    } else if (t->kind == TOK_IDENT && t->text.ptr != NULL &&
               t->text.ptr[0] == '_' && t->text.ptr[1] == '_' &&
               tok_is_ident_str(t, "__builtin_choose_expr")) {
        (void)advance(p);
        (void)expect(p, TOK_LPAREN, "'('");
        int64_t cond_v = 0;
        (void)parse_const_int_expr(p, &cond_v);
        (void)expect(p, TOK_COMMA, "','");
        ZeusExpr *e1 = parse_assign(p);
        (void)expect(p, TOK_COMMA, "','");
        ZeusExpr *e2 = parse_assign(p);
        (void)expect(p, TOK_RPAREN, "')'");
        e = (cond_v != 0) ? e1 : e2;
    } else if (t->kind == TOK_IDENT && t->text.ptr != NULL &&
               t->text.ptr[0] == '_' && t->text.ptr[1] == '_' &&
               (tok_is_ident_str(t, "__builtin_expect") ||
                tok_is_ident_str(t, "__builtin_expect_with_probability"))) {
        bool with_prob = tok_is_ident_str(t, "__builtin_expect_with_probability");
        (void)advance(p);
        (void)expect(p, TOK_LPAREN, "'('");
        ZeusExpr *val = decay_expr(p, parse_assign(p));
        (void)expect(p, TOK_COMMA, "','");
        ZeusExpr *exp_arg = parse_assign(p);
        if (with_prob) {
            (void)expect(p, TOK_COMMA, "','");
            (void)parse_assign(p);
        }
        (void)expect(p, TOK_RPAREN, "')'");
        int64_t exp_v = 0;
        uint8_t hint = 0u;
        if (exp_arg != NULL && zeus_eval_const_int(exp_arg, NULL, &exp_v)) {
            hint = (exp_v != 0) ? 1u : 2u;
        }
        e = make_cast(p, val, p->ty_long);
        if (hint != 0u) {
            e->expect_hint = hint;
        }
    } else if (t->kind == TOK_IDENT && t->text.ptr != NULL &&
               t->text.ptr[0] == '_' && t->text.ptr[1] == '_' &&
               tok_is_ident_str(t, "__builtin_unpredictable")) {
        (void)advance(p);
        (void)expect(p, TOK_LPAREN, "'('");
        ZeusExpr *val = decay_expr(p, parse_assign(p));
        (void)expect(p, TOK_RPAREN, "')'");
        e = make_cast(p, val, p->ty_long);
    } else if (t->kind == TOK_IDENT && t->text.ptr != NULL &&
               t->text.ptr[0] == '_' && t->text.ptr[1] == '_' &&
               tok_is_ident_str(t, "__builtin_assume")) {
        (void)advance(p);
        (void)expect(p, TOK_LPAREN, "'('");
        (void)parse_assign(p);
        (void)expect(p, TOK_RPAREN, "')'");
        e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        e->kind = EXPR_INT_LIT;
        e->loc = tok_loc(p, t);
        e->type = p->ty_void;
        e->int_val = 0u;
    } else if (t->kind == TOK_IDENT && t->text.ptr != NULL &&
               t->text.ptr[0] == '_' && t->text.ptr[1] == '_' &&
               (tok_is_ident_str(t, "__builtin_object_size") ||
                tok_is_ident_str(t, "__builtin_dynamic_object_size"))) {
        (void)advance(p);
        (void)expect(p, TOK_LPAREN, "'('");
        ZeusExpr *ptr_arg = parse_assign(p);
        (void)expect(p, TOK_COMMA, "','");
        int64_t bos_type = 0;
        (void)parse_const_int_expr(p, &bos_type);
        (void)expect(p, TOK_RPAREN, "')'");
        bool known = false;
        uint64_t known_sz = 0u;
        const ZeusExpr *cur_p = ptr_arg;
        uint64_t sub_off = 0u;
        bool off_ok = true;
        while (cur_p != NULL && cur_p->kind == EXPR_CAST) { cur_p = cur_p->cast.operand; }
        if (cur_p != NULL && cur_p->kind == EXPR_BINARY &&
            (cur_p->binary.op == BIN_ADD || cur_p->binary.op == BIN_SUB) &&
            cur_p->type != NULL && cur_p->type->kind == TY_PTR) {
            int64_t kv = 0;
            if (cur_p->binary.lhs->type != NULL && cur_p->binary.lhs->type->kind == TY_PTR &&
                zeus_eval_const_int(cur_p->binary.rhs, NULL, &kv)) {
                uint64_t esz = (cur_p->type->base != NULL && cur_p->type->base->size > 0u)
                                   ? cur_p->type->base->size : 1u;
                int64_t delta = (cur_p->binary.op == BIN_SUB) ? -kv : kv;
                if (delta >= 0) {
                    sub_off = (uint64_t)delta * esz;
                    cur_p = cur_p->binary.lhs;
                } else {
                    off_ok = false;
                }
            } else {
                off_ok = false;
            }
        }
        while (cur_p != NULL && cur_p->kind == EXPR_CAST) { cur_p = cur_p->cast.operand; }
        if (off_ok && cur_p != NULL) {
            if (cur_p->kind == EXPR_UNARY && cur_p->unary.op == UN_ADDR &&
                cur_p->unary.operand != NULL && cur_p->unary.operand->type != NULL &&
                cur_p->unary.operand->type->size > 0u &&
                !cur_p->unary.operand->type->is_incomplete) {
                known = true;
                known_sz = cur_p->unary.operand->type->size;
            } else if ((cur_p->kind == EXPR_VAR || cur_p->kind == EXPR_GLOBAL ||
                        cur_p->kind == EXPR_MEMBER) &&
                       cur_p->type != NULL && cur_p->type->kind == TY_ARRAY &&
                       !cur_p->type->is_incomplete && cur_p->type->size > 0u) {
                known = true;
                known_sz = cur_p->type->size;
            } else if (cur_p->kind == EXPR_STR_LIT) {
                known = true;
                known_sz = (uint64_t)cur_p->str_val.len + 1u;
            }
        }
        ZeusType *sz_ty = get_size_t_type(p);
        uint64_t unknown_val = ((bos_type & 2) != 0)
                                   ? 0u
                                   : (sz_ty->size == 8u ? UINT64_MAX : (uint64_t)UINT32_MAX);
        e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        e->kind = EXPR_INT_LIT;
        e->loc = tok_loc(p, t);
        e->type = sz_ty;
        if (known) {
            e->int_val = (sub_off <= known_sz) ? (known_sz - sub_off) : 0u;
        } else {
            e->int_val = unknown_val;
        }
    } else if (t->kind == TOK_IDENT && t->text.ptr != NULL &&
               t->text.ptr[0] == '_' && t->text.ptr[1] == '_' &&
               (tok_is_ident_str(t, "__nan") || tok_is_ident_str(t, "__builtin_nanf") ||
                tok_is_ident_str(t, "__builtin_nan") || tok_is_ident_str(t, "__builtin_nanl") ||
                tok_is_ident_str(t, "__builtin_inff") || tok_is_ident_str(t, "__builtin_inf") ||
                tok_is_ident_str(t, "__builtin_infl"))) {
        bool is_inf = tok_is_ident_str(t, "__builtin_inff") || tok_is_ident_str(t, "__builtin_inf") ||
                      tok_is_ident_str(t, "__builtin_infl");
        bool is_f32 = tok_is_ident_str(t, "__nan") || tok_is_ident_str(t, "__builtin_nanf") ||
                      tok_is_ident_str(t, "__builtin_inff");
        bool is_ld = tok_is_ident_str(t, "__builtin_nanl") || tok_is_ident_str(t, "__builtin_infl");
        (void)advance(p);
        (void)expect(p, TOK_LPAREN, "'('");
        if (peek(p)->kind != TOK_RPAREN) {
            (void)parse_assign(p);
        }
        (void)expect(p, TOK_RPAREN, "')'");
        uint64_t bits = is_inf ? UINT64_C(0x7ff0000000000000) : UINT64_C(0x7ff8000000000000);
        double dv = 0.0;
        memcpy(&dv, &bits, sizeof(dv));
        e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        e->kind = EXPR_FLOAT_LIT;
        e->loc = tok_loc(p, t);
        e->float_val = dv;
        e->type = is_f32 ? p->ty_float : (is_ld ? p->ty_ldouble : p->ty_double);
    } else if (t->kind == TOK_IDENT && t->text.ptr != NULL &&
               t->text.ptr[0] == '_' && t->text.ptr[1] == '_' &&
               tok_is_ident_str(t, "__builtin_va_arg")) {
        (void)advance(p);
        (void)expect(p, TOK_LPAREN, "'('");
        ZeusExpr *ap = parse_assign(p);
        (void)expect(p, TOK_COMMA, "','");
        ZeusType *vty = parse_type_name(p);
        (void)expect(p, TOK_RPAREN, "')'");
        e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        e->kind = EXPR_VA_ARG;
        e->loc = tok_loc(p, t);
        e->type = vty;
        e->va_arg_expr.ap = ap;
    } else if (t->kind == TOK_IDENT && tok_is_ident_str(t, "__builtin_safec_take")) {
        (void)advance(p);
        (void)expect(p, TOK_LPAREN, "'('");
        ZeusExpr *lv = parse_assign(p);
        (void)expect(p, TOK_RPAREN, "')'");
        bool take_ok_ty = (lv->type != NULL &&
                           (lv->type->kind == TY_PTR ||
                            (lv->type->safec != NULL && lv->type->safec->is_owned_handle) ||
                            (!p->safec_mode && zeus_type_is_integer(lv->type))));
        if (!is_lvalue(lv) || !take_ok_ty) {
            parse_error(p, tok_loc(p, t), "_Take() requires a modifiable pointer or _Owned handle lvalue");
        } else if (lv->type->is_const) {
            parse_error(p, tok_loc(p, t), "[SC0008] _Take() cannot move from a const value");
        }
        e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        e->kind = EXPR_SAFEC_TAKE;
        e->loc = tok_loc(p, t);
        e->type = lv->type != NULL ? unqual_type(p, lv->type) : make_ptr_type(p, p->ty_void);
        e->safec_take.lval = lv;
    } else if (t->kind == TOK_IDENT && tok_is_ident_str(t, "__builtin_counted_by_ref")) {
        (void)advance(p);
        (void)expect(p, TOK_LPAREN, "'('");
        ZeusExpr *a0 = parse_assign(p);
        (void)expect(p, TOK_RPAREN, "')'");
        ZeusExpr *cnt_lval = NULL;
        const ZeusExpr *probe = a0;
        while (probe != NULL && probe->kind == EXPR_CAST && probe->cast.is_implicit) {
            probe = probe->cast.operand;
        }
        const ZeusType *pt = (probe != NULL) ? probe->type : NULL;
        const ZeusSafeCTypeMeta *pm = (pt != NULL) ? pt->safec : NULL;
        if (probe != NULL && probe->kind == EXPR_MEMBER && pm != NULL &&
            pm->bounds_ref_field != NULL) {
            ZeusField *cf = pm->bounds_ref_field;
            ZeusExpr *cm = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
            cm->kind = EXPR_MEMBER;
            cm->loc = tok_loc(p, t);
            cm->type = cf->type;
            cm->member.base = probe->member.base;
            cm->member.field = cf;
            uint64_t coff = cf->offset;
            if (probe->member.base != NULL && probe->member.base->type != NULL) {
                const ZeusType *rt = probe->member.base->type;
                if (probe->member.is_arrow && rt->kind == TY_PTR) { rt = rt->base; }
                uint64_t foff = 0u;
                if (rt != NULL && cf->name.ptr != NULL &&
                    zeus_find_field(rt, cf->name, &foff) != NULL) {
                    coff = foff;
                }
            }
            cm->member.total_offset = coff;
            cm->member.is_arrow = probe->member.is_arrow;
            cnt_lval = cm;
        } else if (pm != NULL && pm->bounds_expr != NULL &&
                   pm->bounds_expr->kind == EXPR_VAR && pm->bounds_expr->var != NULL) {
            ZeusExpr *cv = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
            cv->kind = EXPR_VAR;
            cv->loc = tok_loc(p, t);
            cv->var = pm->bounds_expr->var;
            cv->type = pm->bounds_expr->var->type;
            cnt_lval = cv;
        } else {
            parse_error(p, tok_loc(p, t),
                        "__builtin_counted_by_ref requires a __counted_by or __sized_by expression with a field or variable count");
        }
        e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        e->kind = EXPR_SAFEC_INTRINSIC;
        e->loc = tok_loc(p, t);
        e->type = (cnt_lval != NULL && cnt_lval->type != NULL)
                      ? make_ptr_type(p, cnt_lval->type)
                      : make_ptr_type(p, p->ty_int);
        e->safec_intr.intr_kind = SC_INTR_COUNTED_BY_REF;
        e->safec_intr.arg0 = a0;
        e->safec_intr.arg1 = cnt_lval;
    } else if (t->kind == TOK_IDENT && t->text.ptr != NULL &&
               t->text.ptr[0] == '_' && t->text.ptr[1] == '_' &&
               (tok_is_ident_str(t, "__unsafe_forge_single") ||
                tok_is_ident_str(t, "__unsafe_forge_bidi_indexable") ||
                tok_is_ident_str(t, "__unsafe_forge_null_terminated") ||
                tok_is_ident_str(t, "__null_terminated_to_indexable") ||
                tok_is_ident_str(t, "__unsafe_null_terminated_to_indexable") ||
                tok_is_ident_str(t, "__unsafe_null_terminated_from_indexable") ||
                tok_is_ident_str(t, "__builtin_safec_make_interface"))) {
        uint8_t ik = SC_INTR_FORGE_SINGLE;
        bool takes_type = false;
        if (tok_is_ident_str(t, "__unsafe_forge_single")) {
            ik = SC_INTR_FORGE_SINGLE; takes_type = true;
        } else if (tok_is_ident_str(t, "__unsafe_forge_bidi_indexable")) {
            ik = SC_INTR_FORGE_BIDI; takes_type = true;
        } else if (tok_is_ident_str(t, "__unsafe_forge_null_terminated")) {
            ik = SC_INTR_FORGE_NT; takes_type = true;
        } else if (tok_is_ident_str(t, "__builtin_safec_make_interface")) {
            ik = SC_INTR_MAKE_INTERFACE; takes_type = true;
        } else if (tok_is_ident_str(t, "__null_terminated_to_indexable")) {
            ik = SC_INTR_NT_TO_INDEXABLE;
        } else if (tok_is_ident_str(t, "__unsafe_null_terminated_to_indexable")) {
            ik = SC_INTR_UNSAFE_NT_TO_INDEXABLE;
        } else {
            ik = SC_INTR_UNSAFE_NT_FROM_INDEXABLE;
        }
        (void)advance(p);
        (void)expect(p, TOK_LPAREN, "'('");
        ZeusType *rty = NULL;
        ZeusExpr *a0 = NULL;
        ZeusExpr *a1 = NULL;
        ZeusExpr *a2 = NULL;
        if (takes_type) {
            rty = parse_type_name(p);
            (void)expect(p, TOK_COMMA, "','");
            a0 = decay_expr(p, parse_assign(p));
            if ((ik == SC_INTR_FORGE_BIDI || ik == SC_INTR_MAKE_INTERFACE) && match(p, TOK_COMMA)) {
                a1 = decay_expr(p, parse_assign(p));
            }
        } else {
            a0 = decay_expr(p, parse_assign(p));
            if (match(p, TOK_COMMA)) { a1 = decay_expr(p, parse_assign(p)); }
            if (match(p, TOK_COMMA)) { a2 = decay_expr(p, parse_assign(p)); }
            rty = a0->type != NULL ? clone_type(p->arena, a0->type) : make_ptr_type(p, p->ty_char);
        }
        (void)expect(p, TOK_RPAREN, "')'");
        if (p->safec_mode && rty != NULL && rty->kind == TY_PTR) {
            rty = clone_type(p->arena, rty);
            ZeusSafeCTypeMeta *rm = safec_clone_type_meta(p->arena, rty);
            if (ik == SC_INTR_FORGE_SINGLE) { rm->bounds_kind = SC_BND_SINGLE; }
            else if (ik == SC_INTR_FORGE_BIDI) { rm->bounds_kind = SC_BND_BIDI; }
            else if (ik == SC_INTR_FORGE_NT || ik == SC_INTR_UNSAFE_NT_FROM_INDEXABLE) {
                rm->bounds_kind = SC_BND_TERMINATED_BY;
                rm->terminated_val = 0;
                rm->is_null_terminated = true;
            } else {
                rm->bounds_kind = SC_BND_INDEXABLE;
            }
        }
        e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        e->kind = EXPR_SAFEC_INTRINSIC;
        e->loc = tok_loc(p, t);
        e->type = rty;
        e->safec_intr.intr_kind = ik;
        e->safec_intr.arg0 = a0;
        e->safec_intr.arg1 = a1;
        e->safec_intr.arg2 = a2;
    } else if (t->kind == TOK_IDENT) {
        (void)advance(p);
        int64_t enum_v = 0;
        ZeusField *resolved_fld = NULL;
        uint64_t resolved_off = 0u;
        if (p->resolve_struct_fields != NULL) {
            for (ZeusField *f = p->resolve_struct_fields; f != NULL; f = f->next) {
                if (f->name.ptr == t->text.ptr) {
                    resolved_fld = f;
                    resolved_off = f->offset;
                    break;
                }
                if (f->name.ptr == NULL && f->type != NULL &&
                    (f->type->kind == TY_STRUCT || f->type->kind == TY_UNION)) {
                    uint64_t sub_off = 0u;
                    ZeusField *sf = zeus_find_field(f->type, t->text, &sub_off);
                    if (sf != NULL) {
                        resolved_fld = sf;
                        resolved_off = f->offset + sub_off;
                        break;
                    }
                }
            }
        }
        ScopeVar *sv = resolved_fld == NULL ? lookup_var_or_global(p, t->text) : NULL;
        if (resolved_fld != NULL) {
            e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
            e->kind = EXPR_MEMBER;
            e->loc = tok_loc(p, t);
            e->type = resolved_fld->type;
            e->member.base = NULL;
            e->member.field = resolved_fld;
            e->member.total_offset = resolved_off;
            e->member.is_arrow = false;
        } else if (sv != NULL && sv->var != NULL) {
            e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
            e->kind = EXPR_VAR;
            e->loc = tok_loc(p, t);
            e->var = sv->var;
            e->type = sv->var->type;
        } else if (sv != NULL && sv->global != NULL) {
            e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
            e->kind = EXPR_GLOBAL;
            e->loc = tok_loc(p, t);
            e->global = sv->global;
            e->type = sv->global->type;
        } else if (sv != NULL && sv->func != NULL) {
            e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
            e->kind = EXPR_FUNC_REF;
            e->loc = tok_loc(p, t);
            e->func_ref = sv->func;
            e->type = sv->func->type;
        } else {
            ZeusType *enum_ty = NULL;
            if (lookup_enum_const(p, t->text, &enum_v, &enum_ty)) {
                e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
                e->kind = EXPR_INT_LIT;
                e->loc = tok_loc(p, t);
                if (enum_ty != NULL) {
                    e->type = enum_ty;
                } else if (enum_v < INT32_MIN || enum_v > INT32_MAX) {
                    e->type = p->ty_llong;
                } else {
                    e->type = p->ty_int;
                }
                e->int_val = (uint64_t)enum_v;
            } else {
                ZeusFunc *fn = lookup_func(p, t->text);
                if (fn == NULL && (strncmp(t->text.ptr, "__builtin_zeus_v", 16u) == 0 ||
                                   strcmp(t->text.ptr, "__builtin_zeus_syscall") == 0 ||
                                   strncmp(t->text.ptr, "__builtin_arm_crc32", 19u) == 0 ||
                                   strncmp(t->text.ptr, "__builtin_aarch64_crc32", 23u) == 0)) {
                    ZeusType *fty = ZEUS_ARENA_NEW(p->arena, ZeusType);
                    fty->kind = TY_FUNC;
                    fty->ret = (strcmp(t->text.ptr, "__builtin_zeus_syscall") == 0)
                                   ? p->ty_llong : p->ty_void;
                    fty->is_complete = true;
                    fty->is_unspecified_params = true;
                    fn = ZEUS_ARENA_NEW(p->arena, ZeusFunc);
                    fn->name = t->text;
                    fn->type = fty;
                }
                if (fn == NULL && token_macro_from_system_header(p, t) &&
                    (strcmp(t->text.ptr, "bzero") == 0 || strcmp(t->text.ptr, "bcopy") == 0)) {
                    /* Keep system-macro bzero/bcopy private so user code doesn't inherit it in strict C11 */
                    bool is_bz = (strcmp(t->text.ptr, "bzero") == 0);
                    ZeusFunc **slot = is_bz ? &p->sys_bzero_fn : &p->sys_bcopy_fn;
                    if (*slot == NULL) {
                        ZeusArena *saved_a = p->arena;
                        p->arena = p->decl_arena;
                        ZeusType *size_ty = get_size_t_type(p);
                        ZeusType *fty = ZEUS_ARENA_NEW(p->decl_arena, ZeusType);
                        fty->kind = TY_FUNC;
                        fty->ret = p->ty_void;
                        fty->is_complete = true;
                        if (is_bz) {
                            fty->param_types = ZEUS_ARENA_NEW_ARRAY(p->decl_arena, ZeusType *, 2u);
                            fty->param_types[0] = make_ptr_type(p, p->ty_void);
                            fty->param_types[1] = size_ty;
                            fty->param_count = 2u;
                        } else {
                            fty->param_types = ZEUS_ARENA_NEW_ARRAY(p->decl_arena, ZeusType *, 3u);
                            fty->param_types[0] = make_ptr_type(p, p->ty_void);
                            fty->param_types[1] = make_ptr_type(p, p->ty_void);
                            fty->param_types[2] = size_ty;
                            fty->param_count = 3u;
                        }
                        ZeusFunc *sfn = ZEUS_ARENA_NEW(p->decl_arena, ZeusFunc);
                        sfn->id = p->func_count;
                        sfn->name = t->text;
                        sfn->type = fty;
                        sfn->is_extern = true;
                        sfn->origin_flags = ZEUS_FILE_SYSTEM;
                        if (p->func_tail == NULL) { p->func_head = sfn; p->func_tail = sfn; }
                        else { p->func_tail->next = sfn; p->func_tail = sfn; }
                        p->func_count++;
                        *slot = sfn;
                        p->arena = saved_a;
                    }
                    fn = *slot;
                }
                if (fn != NULL) {
                    e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
                    e->kind = EXPR_FUNC_REF;
                    e->loc = tok_loc(p, t);
                    e->func_ref = fn;
                    e->type = fn->type;
                } else {
                    zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, tok_loc(p, t),
                                   "undeclared identifier '%s'", t->text.ptr);
                    p->had_error = true;
                    e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
                    e->kind = EXPR_INT_LIT;
                    e->loc = tok_loc(p, t);
                    e->type = p->ty_int;
                }
            }
        }
    } else if (match(p, TOK_LPAREN)) {
        if (peek(p)->kind == TOK_LBRACE) {
            ZeusSourceLoc sloc = tok_loc(p, t);
            if (p->cur_func == NULL) {
                parse_error(p, sloc, "statement expression not allowed at file scope");
                uint32_t bdepth = 0u;
                while (peek(p)->kind != TOK_EOF) {
                    ZeusTokenKind k = advance(p)->kind;
                    if (k == TOK_LBRACE) {
                        bdepth++;
                    } else if (k == TOK_RBRACE) {
                        if (bdepth > 0u) { bdepth--; }
                        if (bdepth == 0u) { break; }
                    }
                }
                (void)match(p, TOK_RPAREN);
                e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
                e->kind = EXPR_INT_LIT;
                e->loc = sloc;
                e->type = p->ty_int;
            } else {
                ZeusStmt *blk = parse_block(p);
                (void)expect(p, TOK_RPAREN, "')'");
                ZeusStmt *last = NULL;
                for (ZeusStmt *s = blk->block.first; s != NULL; s = s->next) {
                    last = s;
                }
                ZeusExpr *res = NULL;
                if (last != NULL && last->kind == STMT_EXPR && last->expr != NULL) {
                    res = decay_expr(p, last->expr);
                    last->kind = STMT_EMPTY;
                    last->expr = NULL;
                }
                e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
                e->kind = EXPR_STMT_EXPR;
                e->loc = sloc;
                e->type = (res != NULL && res->type != NULL) ? res->type : p->ty_void;
                e->stmt_expr.block = blk;
                e->stmt_expr.result = res;
            }
        } else {
            e = parse_expr(p);
            (void)expect(p, TOK_RPAREN, "')'");
        }
    } else {
        parse_error(p, tok_loc(p, t), "expected expression");
        if (t->kind != TOK_EOF && t->kind != TOK_SEMI && t->kind != TOK_RBRACE) {
            (void)advance(p);
        }
        e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        e->kind = EXPR_INT_LIT;
        e->loc = tok_loc(p, t);
        e->type = p->ty_int;
    }

    leave_depth(p);
    return e;
}

static ZeusExpr *make_ptr_add(Parser *p, ZeusSourceLoc loc, ZeusExpr *ptr, ZeusExpr *idx, bool is_sub) {
    ZeusType *idx_ty = get_ptrdiff_t_type(p);
    ZeusExpr *scaled = make_cast(p, idx, idx_ty);
    ZeusType *base_ty = refresh_tag_type(ptr->type->base);
    uint64_t elem_sz = base_ty != NULL && base_ty->size > 0u ? base_ty->size : 1u;
    if (elem_sz > 1u) {
        ZeusExpr *sz_lit = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        sz_lit->kind = EXPR_INT_LIT;
        sz_lit->loc = loc;
        sz_lit->type = idx_ty;
        sz_lit->int_val = elem_sz;

        ZeusExpr *mul = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        mul->kind = EXPR_BINARY;
        mul->loc = loc;
        mul->type = idx_ty;
        mul->binary.op = BIN_MUL;
        mul->binary.lhs = scaled;
        mul->binary.rhs = sz_lit;
        scaled = mul;
    }
    ZeusExpr *res = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
    res->kind = EXPR_BINARY;
    res->loc = loc;
    res->type = ptr->type;
    res->binary.op = is_sub ? BIN_SUB : BIN_ADD;
    res->binary.lhs = ptr;
    res->binary.rhs = scaled;
    return res;
}

static ZeusExpr *convert_transparent_union_arg(Parser *p, ZeusType *uty, ZeusExpr *arg) {
    if (uty == NULL || uty->kind != TY_UNION || !uty->is_transparent_union ||
        arg == NULL || arg->type == NULL || zeus_types_compatible(uty, arg->type)) {
        return arg;
    }
    ZeusType *aty = arg->type;
    ZeusField *match_f = NULL;

    /* Pass 1: exact type compatibility (ignoring top-level qualifiers on pointees) */
    for (ZeusField *f = uty->fields; f != NULL; f = f->next) {
        if (f->type == NULL) { continue; }
        if (zeus_types_compatible(unqual_type(p, f->type), unqual_type(p, aty))) {
            match_f = f;
            break;
        }
        if (f->type->kind == TY_PTR && aty->kind == TY_PTR &&
            f->type->base != NULL && aty->base != NULL &&
            zeus_types_compatible(unqual_type(p, f->type->base), unqual_type(p, aty->base))) {
            match_f = f;
            break;
        }
    }
    /* Pass 2: void* / null-pointer-constant conversion */
    if (match_f == NULL) {
        bool is_npc = is_null_ptr_const(arg);
        for (ZeusField *f = uty->fields; f != NULL; f = f->next) {
            if (f->type == NULL || f->type->kind != TY_PTR) { continue; }
            if (is_npc ||
                (aty->kind == TY_PTR && f->type->base != NULL && aty->base != NULL &&
                 (f->type->base->kind == TY_VOID || aty->base->kind == TY_VOID))) {
                match_f = f;
                break;
            }
        }
    }
    /* Pass 3: compatible scalar arithmetic conversion (same-size integer first, then any arith) */
    if (match_f == NULL && zeus_type_is_arith(aty)) {
        for (ZeusField *f = uty->fields; f != NULL; f = f->next) {
            if (f->type == NULL) { continue; }
            if (zeus_type_is_integer(aty) && zeus_type_is_integer(f->type) &&
                f->type->size == aty->size) {
                match_f = f;
                break;
            }
            if (zeus_type_is_float(aty) && zeus_type_is_float(f->type) &&
                f->type->size == aty->size) {
                match_f = f;
                break;
            }
        }
        if (match_f == NULL) {
            for (ZeusField *f = uty->fields; f != NULL; f = f->next) {
                if (f->type != NULL && zeus_type_is_arith(f->type)) {
                    match_f = f;
                    break;
                }
            }
        }
    }
    if (match_f == NULL) {
        return arg;
    }

    ZeusType *u_unqual = unqual_type(p, uty);
    ZeusInit *val_init = ZEUS_ARENA_NEW(p->arena, ZeusInit);
    val_init->kind = INIT_EXPR;
    val_init->type = match_f->type;
    val_init->loc = arg->loc;
    val_init->expr = make_cast(p, arg, match_f->type);

    ZeusInitItem *item = ZEUS_ARENA_NEW(p->arena, ZeusInitItem);
    item->offset = match_f->offset;
    item->field = match_f;
    item->value = val_init;

    ZeusInit *uinit = ZEUS_ARENA_NEW(p->arena, ZeusInit);
    uinit->kind = INIT_LIST;
    uinit->type = u_unqual;
    uinit->loc = arg->loc;
    uinit->items = item;
    uinit->item_count = 1u;

    ZeusExpr *cl = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
    cl->kind = EXPR_COMPOUND_LIT;
    cl->loc = arg->loc;
    cl->type = u_unqual;
    cl->compound_lit.init = uinit;
    if (p->cur_func != NULL) {
        char name_buf[32];
        (void)snprintf(name_buf, sizeof(name_buf), "__tunion.%u", p->anon_counter++);
        ZeusVar *tmp = ZEUS_ARENA_NEW(p->arena, ZeusVar);
        tmp->name = zeus_intern(p->interner, name_buf);
        tmp->type = u_unqual;
        tmp->loc = arg->loc;
        tmp->id = p->cur_func->local_count++;
        cl->compound_lit.temp_var = tmp;
    }
    return cl;
}

static ZeusExpr *parse_postfix_on(Parser *p, ZeusExpr *e) {
    for (;;) {
        const ZeusToken *pt = peek(p);
        ZeusTokenKind pk = (ZeusTokenKind)pt->kind;
        if (pk != TOK_LPAREN && pk != TOK_LBRACKET && pk != TOK_DOT &&
            pk != TOK_ARROW && pk != TOK_INC && pk != TOK_DEC) {
            break;
        }
        ZeusSourceLoc loc = tok_loc(p, pt);
        if (pk == TOK_LPAREN) {
            (void)advance(p);
            ZeusExpr **args = NULL;
            uint32_t arg_count = 0u;
            uint32_t arg_cap = 0u;

            if (peek(p)->kind != TOK_RPAREN) {
                for (;;) {
                    ZeusExpr *arg = decay_expr(p, parse_assign(p));
                    if (arg_count >= arg_cap) {
                        uint32_t next_cap = arg_cap != 0u ? arg_cap * 2u : 8u;
                        ZeusExpr **next = ZEUS_ARENA_NEW_ARRAY(p->arena, ZeusExpr *, next_cap);
                        if (arg_count > 0u) {
                            memcpy(next, args, sizeof(ZeusExpr *) * arg_count);
                        }
                        args = next;
                        arg_cap = next_cap;
                    }
                    args[arg_count++] = arg;
                    if (!match(p, TOK_COMMA)) {
                        break;
                    }
                }
            }
            (void)expect(p, TOK_RPAREN, "')'");

            ZeusType *fn_ty = e->type;
            if (fn_ty != NULL && fn_ty->kind == TY_PTR && fn_ty->base != NULL &&
                fn_ty->base->kind == TY_FUNC) {
                fn_ty = fn_ty->base;
            }
            ZeusType *ret_ty = p->ty_int;
            bool is_poly_builtin = false;
            if (e->kind == EXPR_FUNC_REF && e->func_ref != NULL && e->func_ref->name.ptr != NULL) {
                const char *bn = e->func_ref->name.ptr;
                if ((strcmp(bn, "__atomic_load_n") == 0 ||
                     strcmp(bn, "__c11_atomic_load") == 0) && arg_count >= 1u &&
                    args[0]->type != NULL && args[0]->type->kind == TY_PTR &&
                    args[0]->type->base != NULL) {
                    is_poly_builtin = true;
                    if (args[0]->type->base->kind == TY_VOID) {
                        parse_error(p, loc, "atomic load requires pointer to non-void object type");
                    }
                    ret_ty = unqual_type(p, args[0]->type->base);
                } else if ((strcmp(bn, "__atomic_load") == 0 ||
                            strcmp(bn, "__atomic_store") == 0 ||
                            strcmp(bn, "__atomic_exchange") == 0) &&
                           arg_count >= 3u && args[0]->type != NULL &&
                           args[0]->type->kind == TY_PTR && args[0]->type->base != NULL) {
                    is_poly_builtin = true;
                    if (args[0]->type->base->kind == TY_VOID) {
                        parse_error(p, loc, "atomic operation requires pointer to non-void object type");
                    }
                    ret_ty = p->ty_void;
                } else if (strcmp(bn, "__atomic_compare_exchange") == 0 &&
                           arg_count >= 4u && args[0]->type != NULL &&
                           args[0]->type->kind == TY_PTR && args[0]->type->base != NULL) {
                    is_poly_builtin = true;
                    if (args[0]->type->base->kind == TY_VOID) {
                        parse_error(p, loc, "atomic compare_exchange requires pointer to non-void object type");
                    }
                    ret_ty = p->ty_bool;
                } else if ((strcmp(bn, "__atomic_store_n") == 0 ||
                            strcmp(bn, "__c11_atomic_store") == 0 ||
                            strcmp(bn, "__c11_atomic_init") == 0 ||
                            strcmp(bn, "__atomic_exchange_n") == 0 ||
                            strcmp(bn, "__c11_atomic_exchange") == 0 ||
                            strcmp(bn, "__atomic_fetch_add") == 0 ||
                            strcmp(bn, "__atomic_fetch_sub") == 0 ||
                            strcmp(bn, "__atomic_fetch_and") == 0 ||
                            strcmp(bn, "__atomic_fetch_or") == 0 ||
                            strcmp(bn, "__atomic_fetch_xor") == 0 ||
                            strcmp(bn, "__atomic_fetch_nand") == 0 ||
                            strcmp(bn, "__atomic_add_fetch") == 0 ||
                            strcmp(bn, "__atomic_sub_fetch") == 0 ||
                            strcmp(bn, "__atomic_and_fetch") == 0 ||
                            strcmp(bn, "__atomic_or_fetch") == 0 ||
                            strcmp(bn, "__atomic_xor_fetch") == 0 ||
                            strcmp(bn, "__atomic_nand_fetch") == 0 ||
                            strcmp(bn, "__c11_atomic_fetch_add") == 0 ||
                            strcmp(bn, "__c11_atomic_fetch_sub") == 0 ||
                            strcmp(bn, "__c11_atomic_fetch_and") == 0 ||
                            strcmp(bn, "__c11_atomic_fetch_or") == 0 ||
                            strcmp(bn, "__c11_atomic_fetch_xor") == 0 ||
                            strcmp(bn, "__c11_atomic_fetch_nand") == 0 ||
                            strcmp(bn, "__sync_fetch_and_add") == 0 ||
                            strcmp(bn, "__sync_fetch_and_sub") == 0 ||
                            strcmp(bn, "__sync_fetch_and_and") == 0 ||
                            strcmp(bn, "__sync_fetch_and_or") == 0 ||
                            strcmp(bn, "__sync_fetch_and_xor") == 0 ||
                            strcmp(bn, "__sync_fetch_and_nand") == 0 ||
                            strcmp(bn, "__sync_add_and_fetch") == 0 ||
                            strcmp(bn, "__sync_sub_and_fetch") == 0 ||
                            strcmp(bn, "__sync_and_and_fetch") == 0 ||
                            strcmp(bn, "__sync_or_and_fetch") == 0 ||
                            strcmp(bn, "__sync_xor_and_fetch") == 0 ||
                            strcmp(bn, "__sync_nand_and_fetch") == 0 ||
                            strcmp(bn, "__sync_lock_test_and_set") == 0) &&
                           arg_count >= 2u && args[0]->type != NULL &&
                           args[0]->type->kind == TY_PTR && args[0]->type->base != NULL) {
                    is_poly_builtin = true;
                    if (args[0]->type->base->kind == TY_VOID) {
                        parse_error(p, loc, "atomic operation requires pointer to non-void object type");
                    }
                    ZeusType *elem = unqual_type(p, args[0]->type->base);
                    bool is_add_sub =
                        (strcmp(bn, "__atomic_fetch_add") == 0 ||
                         strcmp(bn, "__atomic_fetch_sub") == 0 ||
                         strcmp(bn, "__atomic_add_fetch") == 0 ||
                         strcmp(bn, "__atomic_sub_fetch") == 0 ||
                         strcmp(bn, "__c11_atomic_fetch_add") == 0 ||
                         strcmp(bn, "__c11_atomic_fetch_sub") == 0 ||
                         strcmp(bn, "__sync_fetch_and_add") == 0 ||
                         strcmp(bn, "__sync_fetch_and_sub") == 0 ||
                         strcmp(bn, "__sync_add_and_fetch") == 0 ||
                         strcmp(bn, "__sync_sub_and_fetch") == 0);
                    if (is_add_sub && elem->kind == TY_PTR) {
                        ZeusType *diff_ty = get_ptrdiff_t_type(p);
                        args[1] = make_cast(p, args[1], diff_ty);
                    } else if (zeus_type_is_scalar(elem)) {
                        args[1] = make_cast(p, args[1], elem);
                    }
                    bool is_void_ret = (strcmp(bn, "__atomic_store_n") == 0 ||
                                        strcmp(bn, "__c11_atomic_store") == 0 ||
                                        strcmp(bn, "__c11_atomic_init") == 0);
                    ret_ty = is_void_ret ? p->ty_void : elem;
                } else if ((strcmp(bn, "__atomic_compare_exchange_n") == 0 ||
                            strcmp(bn, "__c11_atomic_compare_exchange_strong") == 0 ||
                            strcmp(bn, "__c11_atomic_compare_exchange_weak") == 0) &&
                           arg_count >= 3u && args[0]->type != NULL &&
                           args[0]->type->kind == TY_PTR && args[0]->type->base != NULL) {
                    is_poly_builtin = true;
                    if (args[0]->type->base->kind == TY_VOID) {
                        parse_error(p, loc, "atomic compare_exchange requires pointer to non-void object type");
                    }
                    ZeusType *elem = unqual_type(p, args[0]->type->base);
                    if (zeus_type_is_scalar(elem)) {
                        args[2] = make_cast(p, args[2], elem);
                    }
                    ret_ty = p->ty_bool;
                } else if ((strcmp(bn, "__sync_val_compare_and_swap") == 0 ||
                            strcmp(bn, "__sync_bool_compare_and_swap") == 0) &&
                           arg_count >= 3u && args[0]->type != NULL &&
                           args[0]->type->kind == TY_PTR && args[0]->type->base != NULL) {
                    is_poly_builtin = true;
                    ZeusType *elem = unqual_type(p, args[0]->type->base);
                    args[1] = make_cast(p, args[1], elem);
                    args[2] = make_cast(p, args[2], elem);
                    ret_ty = (strcmp(bn, "__sync_val_compare_and_swap") == 0) ? elem : p->ty_bool;
                } else if ((strcmp(bn, "__c11_atomic_is_lock_free") == 0 ||
                            strcmp(bn, "__atomic_is_lock_free") == 0 ||
                            strcmp(bn, "__atomic_always_lock_free") == 0) &&
                           arg_count >= 1u) {
                    is_poly_builtin = true;
                    ret_ty = p->ty_bool;
                } else if (strcmp(bn, "__atomic_test_and_set") == 0 && arg_count >= 1u) {
                    is_poly_builtin = true;
                    ret_ty = p->ty_bool;
                } else if ((strcmp(bn, "__atomic_clear") == 0 ||
                            strcmp(bn, "__sync_lock_release") == 0) && arg_count >= 1u) {
                    is_poly_builtin = true;
                    ret_ty = p->ty_void;
                } else if (strcmp(bn, "__builtin_add_overflow") == 0 ||
                           strcmp(bn, "__builtin_sub_overflow") == 0 ||
                           strcmp(bn, "__builtin_mul_overflow") == 0 ||
                           strcmp(bn, "__builtin_sadd_overflow") == 0 ||
                           strcmp(bn, "__builtin_saddl_overflow") == 0 ||
                           strcmp(bn, "__builtin_saddll_overflow") == 0 ||
                           strcmp(bn, "__builtin_uadd_overflow") == 0 ||
                           strcmp(bn, "__builtin_uaddl_overflow") == 0 ||
                           strcmp(bn, "__builtin_uaddll_overflow") == 0 ||
                           strcmp(bn, "__builtin_ssub_overflow") == 0 ||
                           strcmp(bn, "__builtin_ssubl_overflow") == 0 ||
                           strcmp(bn, "__builtin_ssubll_overflow") == 0 ||
                           strcmp(bn, "__builtin_usub_overflow") == 0 ||
                           strcmp(bn, "__builtin_usubl_overflow") == 0 ||
                           strcmp(bn, "__builtin_usubll_overflow") == 0 ||
                           strcmp(bn, "__builtin_smul_overflow") == 0 ||
                           strcmp(bn, "__builtin_smull_overflow") == 0 ||
                           strcmp(bn, "__builtin_smulll_overflow") == 0 ||
                           strcmp(bn, "__builtin_umul_overflow") == 0 ||
                           strcmp(bn, "__builtin_umull_overflow") == 0 ||
                           strcmp(bn, "__builtin_umulll_overflow") == 0) {
                    is_poly_builtin = true;
                    ret_ty = p->ty_bool;
                    if (arg_count != 3u) {
                        zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, loc,
                                       "'%s' requires exactly 3 arguments, got %u", bn, arg_count);
                        p->had_error = true;
                    } else if (args[0]->type == NULL || !zeus_type_is_integer(args[0]->type) ||
                               args[0]->type->kind == TY_INT128 || args[0]->type->kind == TY_UINT128 ||
                               args[1]->type == NULL || !zeus_type_is_integer(args[1]->type) ||
                               args[1]->type->kind == TY_INT128 || args[1]->type->kind == TY_UINT128) {
                        zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, loc,
                                       "'%s' operands must be standard integer types", bn);
                        p->had_error = true;
                    } else if (args[2]->type == NULL || args[2]->type->kind != TY_PTR ||
                               args[2]->type->base == NULL || !zeus_type_is_integer(args[2]->type->base) ||
                               args[2]->type->base->kind == TY_INT128 || args[2]->type->base->kind == TY_UINT128 ||
                               args[2]->type->base->is_const) {
                        zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, loc,
                                       "'%s' result argument must be a pointer to a non-const standard integer", bn);
                        p->had_error = true;
                    }
                } else if (strcmp(bn, "__builtin_add_overflow_p") == 0 ||
                           strcmp(bn, "__builtin_sub_overflow_p") == 0 ||
                           strcmp(bn, "__builtin_mul_overflow_p") == 0) {
                    is_poly_builtin = true;
                    ret_ty = p->ty_bool;
                    if (arg_count != 3u) {
                        zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, loc,
                                       "'%s' requires exactly 3 arguments, got %u", bn, arg_count);
                        p->had_error = true;
                    }
                } else if (strcmp(bn, "__builtin_assume_aligned") == 0 && arg_count >= 2u) {
                    is_poly_builtin = true;
                    ret_ty = make_ptr_type(p, p->ty_void);
                } else if ((strcmp(bn, "__builtin_clzg") == 0 ||
                            strcmp(bn, "__builtin_ctzg") == 0) &&
                           arg_count >= 1u && arg_count <= 2u) {
                    is_poly_builtin = true;
                    ret_ty = p->ty_int;
                } else if (strcmp(bn, "__atomic_thread_fence") == 0 ||
                           strcmp(bn, "__atomic_signal_fence") == 0 ||
                           strcmp(bn, "__sync_synchronize") == 0) {
                    is_poly_builtin = true;
                    ret_ty = p->ty_void;
                } else if (strncmp(bn, "__builtin_zeus_v", 16u) == 0) {
                    const char *vsuf = bn + 16u;
                    is_poly_builtin = true;
                    if (strncmp(vsuf, "load_", 5u) == 0 ||
                        strncmp(vsuf, "splat_", 6u) == 0 ||
                        strncmp(vsuf, "bitcast_", 8u) == 0) {
                        const char *ts = (vsuf[0] == 'l') ? (vsuf + 5u)
                                       : (vsuf[0] == 's') ? (vsuf + 6u)
                                                          : (vsuf + 8u);
                        ZeusType *eb = NULL;
                        uint64_t vbytes = 16u;
                        if (strcmp(ts, "v16u8") == 0)       { eb = p->ty_uchar;  vbytes = 16u; }
                        else if (strcmp(ts, "v16i8") == 0)  { eb = p->ty_schar;  vbytes = 16u; }
                        else if (strcmp(ts, "v8u16") == 0)  { eb = p->ty_ushort; vbytes = 16u; }
                        else if (strcmp(ts, "v8i16") == 0)  { eb = p->ty_short;  vbytes = 16u; }
                        else if (strcmp(ts, "v4u32") == 0)  { eb = p->ty_uint;   vbytes = 16u; }
                        else if (strcmp(ts, "v4i32") == 0)  { eb = p->ty_int;    vbytes = 16u; }
                        else if (strcmp(ts, "v2u64") == 0)  { eb = p->ty_ullong; vbytes = 16u; }
                        else if (strcmp(ts, "v2i64") == 0)  { eb = p->ty_llong;  vbytes = 16u; }
                        else if (strcmp(ts, "v8f16") == 0)  { eb = p->ty_f16;    vbytes = 16u; }
                        else if (strcmp(ts, "v4f32") == 0)  { eb = p->ty_float;  vbytes = 16u; }
                        else if (strcmp(ts, "v2f64") == 0)  { eb = p->ty_double; vbytes = 16u; }
                        else if (strcmp(ts, "v8u8") == 0)   { eb = p->ty_uchar;  vbytes = 8u; }
                        else if (strcmp(ts, "v8i8") == 0)   { eb = p->ty_schar;  vbytes = 8u; }
                        else if (strcmp(ts, "v4u16") == 0)  { eb = p->ty_ushort; vbytes = 8u; }
                        else if (strcmp(ts, "v4i16") == 0)  { eb = p->ty_short;  vbytes = 8u; }
                        else if (strcmp(ts, "v2u32") == 0)  { eb = p->ty_uint;   vbytes = 8u; }
                        else if (strcmp(ts, "v2i32") == 0)  { eb = p->ty_int;    vbytes = 8u; }
                        else if (strcmp(ts, "v1u64") == 0)  { eb = p->ty_ullong; vbytes = 8u; }
                        else if (strcmp(ts, "v1i64") == 0)  { eb = p->ty_llong;  vbytes = 8u; }
                        else if (strcmp(ts, "v4f16") == 0)  { eb = p->ty_f16;   vbytes = 8u; }
                        else if (strcmp(ts, "v2f32") == 0)  { eb = p->ty_float;  vbytes = 8u; }
                        else if (strcmp(ts, "v1f64") == 0)  { eb = p->ty_double; vbytes = 8u; }
                        else if (strcmp(ts, "v32u8") == 0)  { eb = p->ty_uchar;  vbytes = 32u; }
                        else if (strcmp(ts, "v32i8") == 0)  { eb = p->ty_schar;  vbytes = 32u; }
                        else if (strcmp(ts, "v16u16") == 0) { eb = p->ty_ushort; vbytes = 32u; }
                        else if (strcmp(ts, "v16i16") == 0) { eb = p->ty_short;  vbytes = 32u; }
                        else if (strcmp(ts, "v8u32") == 0)  { eb = p->ty_uint;   vbytes = 32u; }
                        else if (strcmp(ts, "v8i32") == 0)  { eb = p->ty_int;    vbytes = 32u; }
                        else if (strcmp(ts, "v4u64") == 0)  { eb = p->ty_ullong; vbytes = 32u; }
                        else if (strcmp(ts, "v4i64") == 0)  { eb = p->ty_llong;  vbytes = 32u; }
                        else if (strcmp(ts, "v8f32") == 0)  { eb = p->ty_float;  vbytes = 32u; }
                        else if (strcmp(ts, "v4f64") == 0)  { eb = p->ty_double; vbytes = 32u; }
                        if (eb != NULL && arg_count == 1u) {
                            ret_ty = make_vector_type(p, eb, 2u, vbytes, loc);
                        } else {
                            parse_error(p, loc, "invalid vector builtin invocation");
                            ret_ty = p->ty_int;
                        }
                    } else if ((strcmp(vsuf, "getlow") == 0 || strcmp(vsuf, "gethigh") == 0) &&
                               arg_count == 1u && args[0]->type != NULL &&
                               args[0]->type->kind == TY_VECTOR && args[0]->type->base != NULL) {
                        ret_ty = make_vector_type(p, args[0]->type->base, 2u, 8u, loc);
                    } else if (strcmp(vsuf, "combine") == 0 && arg_count == 2u &&
                               args[0]->type != NULL && args[0]->type->kind == TY_VECTOR &&
                               args[0]->type->base != NULL) {
                        ret_ty = make_vector_type(p, args[0]->type->base, 2u, 16u, loc);
                    } else if ((strcmp(vsuf, "smull") == 0 || strcmp(vsuf, "umull") == 0 ||
                                strcmp(vsuf, "sshll") == 0 || strcmp(vsuf, "ushll") == 0) &&
                               arg_count == 2u && args[0]->type != NULL &&
                               args[0]->type->kind == TY_VECTOR && args[0]->type->base != NULL) {
                        bool is_u = (vsuf[0] == 'u');
                        uint64_t eb_sz = args[0]->type->base->size;
                        ZeusType *wb = (eb_sz == 1u) ? (is_u ? p->ty_ushort : p->ty_short)
                                     : (eb_sz == 2u) ? (is_u ? p->ty_uint : p->ty_int)
                                                     : (is_u ? p->ty_ullong : p->ty_llong);
                        ret_ty = make_vector_type(p, wb, 2u, 16u, loc);
                    } else if ((strcmp(vsuf, "xtn") == 0 || strcmp(vsuf, "sqxtn") == 0 ||
                                strcmp(vsuf, "uqxtn") == 0 || strcmp(vsuf, "sqxtun") == 0 ||
                                strcmp(vsuf, "shrn") == 0 || strcmp(vsuf, "rshrn") == 0 ||
                                strcmp(vsuf, "sqrshrun") == 0) &&
                               arg_count >= 1u && args[0]->type != NULL &&
                               args[0]->type->kind == TY_VECTOR && args[0]->type->base != NULL) {
                        bool force_u = (strcmp(vsuf, "uqxtn") == 0 || strcmp(vsuf, "sqxtun") == 0 ||
                                        strcmp(vsuf, "sqrshrun") == 0);
                        bool is_u = force_u || args[0]->type->base->is_unsigned;
                        uint64_t eb_sz = args[0]->type->base->size;
                        ZeusType *nb = (eb_sz == 2u) ? (is_u ? p->ty_uchar : p->ty_schar)
                                     : (eb_sz == 4u) ? (is_u ? p->ty_ushort : p->ty_short)
                                                     : (is_u ? p->ty_uint : p->ty_int);
                        ret_ty = make_vector_type(p, nb, 2u, 8u, loc);
                    } else if ((strcmp(vsuf, "fcvtzs") == 0 || strcmp(vsuf, "fcvtzu") == 0) &&
                               arg_count == 1u && args[0]->type != NULL &&
                               args[0]->type->kind == TY_VECTOR) {
                        ZeusType *ib = (vsuf[5] == 'u') ? p->ty_uint : p->ty_int;
                        ret_ty = make_vector_type(p, ib, 2u, args[0]->type->size, loc);
                    } else if ((strcmp(vsuf, "fcvtl_f32_f16") == 0 || strcmp(vsuf, "fcvtl2_f32_f16") == 0) &&
                               arg_count == 1u && args[0]->type != NULL &&
                               args[0]->type->kind == TY_VECTOR) {
                        ret_ty = make_vector_type(p, p->ty_float, 2u, 16u, loc);
                    } else if (strcmp(vsuf, "fcvtn_f16_f32") == 0 && arg_count == 1u &&
                               args[0]->type != NULL && args[0]->type->kind == TY_VECTOR) {
                        ret_ty = make_vector_type(p, p->ty_f16, 2u, 8u, loc);
                    } else if (strcmp(vsuf, "fcvtn2_f16_f32") == 0 && arg_count == 2u &&
                               args[0]->type != NULL && args[0]->type->kind == TY_VECTOR) {
                        ret_ty = make_vector_type(p, p->ty_f16, 2u, 16u, loc);
                    } else if (strcmp(vsuf, "getlane") == 0 && arg_count == 2u &&
                               args[0]->type != NULL && args[0]->type->kind == TY_VECTOR &&
                               args[0]->type->base != NULL) {
                        ret_ty = args[0]->type->base;
                    } else if (strcmp(vsuf, "store") == 0 && arg_count == 2u) {
                        ret_ty = p->ty_void;
                    } else if (strcmp(vsuf, "movmask") == 0 && arg_count == 1u) {
                        ret_ty = p->ty_int;
                    } else if (strcmp(vsuf, "reduce") == 0 && arg_count == 2u &&
                               args[0]->type != NULL && args[0]->type->kind == TY_VECTOR &&
                               args[0]->type->base != NULL) {
                        ret_ty = args[0]->type->base;
                    } else if (strcmp(vsuf, "cmp") == 0 && arg_count == 3u &&
                               args[0]->type != NULL && args[0]->type->kind == TY_VECTOR &&
                               args[0]->type->base != NULL) {
                        ZeusType *ab = args[0]->type->base;
                        if (ab->kind == TY_FLOAT) {
                            ret_ty = make_vector_type(p, p->ty_uint, 2u, args[0]->type->size, loc);
                        } else if (ab->kind == TY_DOUBLE) {
                            ret_ty = make_vector_type(p, p->ty_ullong, 2u, args[0]->type->size, loc);
                        } else {
                            ret_ty = unqual_type(p, args[0]->type);
                        }
                    } else if (strcmp(vsuf, "select") == 0 && arg_count == 3u &&
                               args[1]->type != NULL && args[1]->type->kind == TY_VECTOR) {
                        ret_ty = unqual_type(p, args[1]->type);
                    } else if (arg_count >= 1u && args[0]->type != NULL &&
                               args[0]->type->kind == TY_VECTOR) {
                        ret_ty = unqual_type(p, args[0]->type);
                    } else {
                        parse_error(p, loc, "invalid vector builtin operand type");
                        ret_ty = p->ty_int;
                    }
                } else if ((strncmp(bn, "__builtin_arm_crc32", 19u) == 0 ||
                            strncmp(bn, "__builtin_aarch64_crc32", 23u) == 0) &&
                           arg_count == 2u) {
                    is_poly_builtin = true;
                    ret_ty = p->ty_uint;
                }
            }
            if (is_poly_builtin) {
                /* Polymorphic builtin typing resolved above. */
            } else if (fn_ty != NULL && fn_ty->kind == TY_FUNC) {
                ret_ty = fn_ty->ret;
                if (!fn_ty->is_variadic && !fn_ty->is_unspecified_params &&
                    arg_count != fn_ty->param_count) {
                    zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, loc,
                                   "function expects %u arguments, got %u",
                                   fn_ty->param_count, arg_count);
                    p->had_error = true;
                } else if (fn_ty->is_variadic && arg_count < fn_ty->param_count) {
                    zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, loc,
                                   "variadic function expects at least %u arguments, got %u",
                                   fn_ty->param_count, arg_count);
                    p->had_error = true;
                }
                for (uint32_t i = 0u; i < arg_count; i++) {
                    if (i < fn_ty->param_count) {
                        ZeusType *pty = fn_ty->param_types[i];
                        if (pty != NULL && pty->kind == TY_UNION && pty->is_transparent_union) {
                            args[i] = convert_transparent_union_arg(p, pty, args[i]);
                        }
                        check_assign_types(p, args[i]->loc, pty, args[i]->type, args[i]);
                        args[i] = make_cast(p, args[i], pty);
                    } else if (zeus_type_is_integer(args[i]->type)) {
                        args[i] = make_cast(p, args[i], expr_promoted_type(p, args[i]));
                    } else if (args[i]->type->kind == TY_FLOAT || args[i]->type->kind == TY_F16) {
                        args[i] = make_cast(p, args[i], p->ty_double);
                    }
                }
            } else {
                parse_error(p, loc, "called object is not a function or function pointer");
            }

            ZeusExpr *call = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
            call->kind = EXPR_CALL;
            call->loc = loc;
            call->type = ret_ty;
            call->call.callee = e;
            call->call.args = args;
            call->call.arg_count = arg_count;
            e = call;
        } else if (pk == TOK_LBRACKET) {
            (void)advance(p);
            ZeusExpr *idx = decay_expr(p, parse_expr(p));
            (void)expect(p, TOK_RBRACKET, "']'");
            ZeusExpr *base = decay_expr(p, e);
            ZeusExpr *addr = NULL;
            if (base->type->kind == TY_VECTOR && zeus_type_is_integer(idx->type)) {
                ZeusType *elem_ty = base->type->base;
                if ((base->type->is_const && !elem_ty->is_const) ||
                    (base->type->is_volatile && !elem_ty->is_volatile)) {
                    elem_ty = clone_type(p->arena, elem_ty);
                    if (base->type->is_const) { elem_ty->is_const = true; }
                    if (base->type->is_volatile) { elem_ty->is_volatile = true; }
                }
                ZeusExpr *vaddr = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
                vaddr->kind = EXPR_UNARY;
                vaddr->loc = loc;
                vaddr->type = make_ptr_type_unqual(p, elem_ty);
                vaddr->unary.op = UN_ADDR;
                vaddr->unary.operand = base;
                vaddr->unary.is_decay = true;
                addr = make_ptr_add(p, loc, vaddr, idx, false);
            } else if (base->type->kind == TY_PTR && zeus_type_is_integer(idx->type)) {
                addr = make_ptr_add(p, loc, base, idx, false);
            } else if (idx->type->kind == TY_PTR && zeus_type_is_integer(base->type)) {
                addr = make_ptr_add(p, loc, idx, base, false);
            } else {
                parse_error(p, loc, "subscripted value must be an array or pointer");
                addr = base;
            }
            ZeusExpr *deref = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
            deref->kind = EXPR_UNARY;
            deref->loc = loc;
            deref->type = addr->type->kind == TY_PTR ? addr->type->base : p->ty_int;
            deref->unary.op = UN_DEREF;
            deref->unary.operand = addr;
            e = deref;
        } else if (pk == TOK_DOT || pk == TOK_ARROW) {
            bool is_arrow = (pk == TOK_ARROW);
            (void)advance(p);
            if (peek(p)->kind != TOK_IDENT) {
                parse_error(p, tok_loc(p, peek(p)), "expected member name after '.' or '->'");
                break;
            }
            const ZeusToken *ftok = advance(p);
            ZeusSourceLoc field_loc = tok_loc(p, ftok);
            ZeusStr fname = ftok->text;
            ZeusExpr *base = is_arrow ? decay_expr(p, e) : e;
            ZeusType *rec_ty = base->type;
            if (is_arrow) {
                if (rec_ty == NULL || rec_ty->kind != TY_PTR || rec_ty->base == NULL) {
                    parse_error(p, loc, "'->' requires pointer to struct or union");
                    break;
                }
                rec_ty = refresh_tag_type(rec_ty->base);
            } else {
                rec_ty = refresh_tag_type(rec_ty);
            }
            uint64_t total_off = 0u;
            ZeusField *f = zeus_find_field(rec_ty, fname, &total_off);
            if (f == NULL) {
                zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, loc,
                               "no member named '%s' in struct/union", fname.ptr);
                p->had_error = true;
                break;
            }
            ZeusType *mty = f->type;
            if ((rec_ty->is_const && !mty->is_const) || (rec_ty->is_volatile && !mty->is_volatile)) {
                mty = clone_type(p->arena, mty);
                if (rec_ty->is_const) { mty->is_const = true; }
                if (rec_ty->is_volatile) { mty->is_volatile = true; }
            }
            ZeusExpr *mem = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
            mem->kind = EXPR_MEMBER;
            mem->loc = loc;
            mem->type = mty;
            mem->member.base = base;
            mem->member.field = f;
            mem->member.field_line = field_loc.line;
            mem->member.field_col = field_loc.col;
            mem->member.total_offset = total_off;
            mem->member.is_arrow = is_arrow;
            e = mem;
        } else {
            bool is_inc = (pk == TOK_INC);
            (void)advance(p);
            if (!is_lvalue(e) || e->type->kind == TY_ARRAY || e->type->kind == TY_FUNC) {
                parse_error(p, loc, "operand of postfix increment/decrement must be a modifiable lvalue");
            } else if (e->type->is_const) {
                parse_error(p, loc, "cannot modify const-qualified object");
            }
            ZeusExpr *post = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
            post->kind = is_inc ? EXPR_POST_INC : EXPR_POST_DEC;
            post->loc = loc;
            post->type = unqual_type(p, e->type);
            post->unary.operand = e;
            e = post;
        }
    }
    return e;
}

static ZeusExpr *finish_compound_literal(Parser *p, ZeusSourceLoc loc, ZeusType *ty) {
    if (ty->kind == TY_ARRAY && ty->is_incomplete) {
        ty = clone_type(p->arena, ty);
    }
    ZeusInit *init = parse_initializer(p, ty);
    ZeusExpr *cl = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
    cl->kind = EXPR_COMPOUND_LIT;
    cl->loc = loc;
    cl->type = ty;
    cl->compound_lit.init = init;
    if (p->cur_func != NULL) {
        char name_buf[32];
        (void)snprintf(name_buf, sizeof(name_buf), "__clit.%u", p->anon_counter++);
        ZeusVar *tmp = ZEUS_ARENA_NEW(p->arena, ZeusVar);
        tmp->name = zeus_intern(p->interner, name_buf);
        tmp->type = ty;
        tmp->loc = loc;
        tmp->id = p->cur_func->local_count++;
        cl->compound_lit.temp_var = tmp;
    }
    return parse_postfix_on(p, cl);
}

static ZeusExpr *parse_postfix(Parser *p) {
    /* Compound literal starting with `(type){ ... }` */
    if (peek(p)->kind == TOK_LPAREN && is_typename_start(p, peek_at(p, 1u))) {
        size_t save = p->pos;
        ZeusSourceLoc loc = tok_loc(p, advance(p));
        ZeusType *ty = parse_type_name(p);
        if (match(p, TOK_RPAREN) && peek(p)->kind == TOK_LBRACE) {
            return finish_compound_literal(p, loc, ty);
        }
        p->pos = save;
    }
    ZeusExpr *prim = parse_primary(p);
    ZeusTokenKind pk = (ZeusTokenKind)peek(p)->kind;
    if (pk != TOK_LPAREN && pk != TOK_LBRACKET && pk != TOK_DOT &&
        pk != TOK_ARROW && pk != TOK_INC && pk != TOK_DEC) {
        return prim;
    }
    return parse_postfix_on(p, prim);
}

static ZeusExpr *parse_unary(Parser *p);

static bool cast_types_identical_redundant(const ZeusType *a, const ZeusType *b, uint32_t depth) {
    if (a == NULL || b == NULL || depth > 8u) { return false; }
    if (a->kind != b->kind || a->size != b->size || a->is_unsigned != b->is_unsigned) {
        return false;
    }
    uint32_t da = (a->safec != NULL && a->safec->is_distinct) ? a->safec->distinct_id : 0u;
    uint32_t db = (b->safec != NULL && b->safec->is_distinct) ? b->safec->distinct_id : 0u;
    if (da != db) { return false; }
    if (a->kind == TY_ENUM || a->kind == TY_STRUCT || a->kind == TY_UNION) {
        const ZeusType *ca = a->canon != NULL ? a->canon : a;
        const ZeusType *cb = b->canon != NULL ? b->canon : b;
        return ca == cb;
    }
    if (a->kind == TY_PTR) {
        if (a->base == NULL || b->base == NULL) { return false; }
        if (a->base->is_const != b->base->is_const ||
            a->base->is_volatile != b->base->is_volatile ||
            a->base->is_atomic != b->base->is_atomic) {
            return false;
        }
        return cast_types_identical_redundant(a->base, b->base, depth + 1u);
    }
    if (a->kind == TY_ARRAY || a->kind == TY_VECTOR) {
        return a->array_len == b->array_len &&
               cast_types_identical_redundant(a->base, b->base, depth + 1u);
    }
    if (a->kind == TY_FUNC) { return false; }
    return true;
}

static ZeusExpr *parse_cast(Parser *p) {
    const ZeusToken *t = peek(p);
    if (t->kind == TOK_INT_LIT) {
        (void)advance(p);
        ZeusExpr *e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        e->kind = EXPR_INT_LIT;
        e->loc = tok_loc(p, t);
        e->type = (t->int_suffix == 0u && t->int_val <= (uint64_t)INT32_MAX)
                      ? p->ty_int
                      : int_literal_type(p, t);
        e->int_val = t->int_val;
        ZeusTokenKind pk = (ZeusTokenKind)peek(p)->kind;
        if (pk == TOK_LBRACKET || pk == TOK_LPAREN || pk == TOK_DOT ||
            pk == TOK_ARROW || pk == TOK_INC || pk == TOK_DEC) {
            return parse_postfix_on(p, e);
        }
        return e;
    }
    if (t->kind == TOK_IDENT &&
        (t->text.ptr == NULL || t->text.ptr[0] != '_' ||
         (!tok_is_ident_str(t, "__alignof__") && !tok_is_ident_str(t, "__alignof") &&
          !tok_is_ident_str(t, "__extension__")))) {
        ZeusExpr *prim = parse_primary(p);
        ZeusTokenKind pk = (ZeusTokenKind)peek(p)->kind;
        if (pk != TOK_LPAREN && pk != TOK_LBRACKET && pk != TOK_DOT &&
            pk != TOK_ARROW && pk != TOK_INC && pk != TOK_DEC) {
            return prim;
        }
        return parse_postfix_on(p, prim);
    }
    if (t->kind == TOK_LPAREN) {
        if (peek_at(p, 1u)->kind == TOK_LBRACE) {
            return parse_unary(p);
        }
        if (!is_typename_start(p, peek_at(p, 1u))) {
            /* Fast path for parenthesized expressions `(expr)`: avoids calling
             * is_typename_start/lookup_typedef a second time in parse_postfix and skips
             * parse_unary + parse_postfix + parse_primary recursion! */
            if (!enter_depth(p)) {
                ZeusExpr *err = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
                err->kind = EXPR_INT_LIT;
                err->type = p->ty_int;
                return err;
            }
            (void)advance(p);
            ZeusExpr *inner = parse_expr(p);
            (void)expect(p, TOK_RPAREN, "')'");
            leave_depth(p);
            ZeusTokenKind pk = (ZeusTokenKind)peek(p)->kind;
            if (pk != TOK_LPAREN && pk != TOK_LBRACKET && pk != TOK_DOT &&
                pk != TOK_ARROW && pk != TOK_INC && pk != TOK_DEC) {
                return inner;
            }
            return parse_postfix_on(p, inner);
        }
        ZeusSourceLoc loc = tok_loc(p, peek(p));
        if (!enter_depth(p)) {
            return parse_unary(p);
        }
        (void)advance(p);
        ZeusType *target_ty = parse_type_name(p);
        if (match(p, TOK_RPAREN) && peek(p)->kind == TOK_LBRACE) {
            /* Compound literal `(type){ ... }`: finish directly without rewinding
             * so any struct/union/enum tag defined inside `type` is not parsed twice. */
            ZeusExpr *cl = finish_compound_literal(p, loc, target_ty);
            leave_depth(p);
            return cl;
        }
        ZeusExpr *operand = decay_expr(p, parse_cast(p));
        leave_depth(p);
        if (operand->type->kind == TY_NULLPTR &&
            target_ty->kind != TY_VOID && target_ty->kind != TY_PTR &&
            target_ty->kind != TY_BOOL && target_ty->kind != TY_NULLPTR) {
            parse_error(p, loc, "cannot cast 'nullptr_t' to non-pointer type");
        } else if (target_ty->kind == TY_NULLPTR &&
                   operand->type->kind != TY_NULLPTR && !is_null_ptr_const(operand)) {
            parse_error(p, loc, "cannot cast non-null expression to 'nullptr_t'");
        } else if ((target_ty->kind == TY_PTR && zeus_type_is_float(operand->type)) ||
                   (zeus_type_is_float(target_ty) && operand->type->kind == TY_PTR)) {
            parse_error(p, loc, "cannot cast between pointer and floating type");
        } else if (target_ty->kind != TY_VOID &&
                   (!zeus_type_is_scalar(target_ty) || !zeus_type_is_scalar(operand->type))) {
            const ZeusType *tc = target_ty->canon != NULL ? target_ty->canon : target_ty;
            const ZeusType *oc = operand->type->canon != NULL ? operand->type->canon : operand->type;
            bool same_agg = ((target_ty->kind == TY_STRUCT || target_ty->kind == TY_UNION) &&
                             target_ty->kind == operand->type->kind && tc == oc) ||
                            (target_ty->kind == TY_VECTOR && operand->type->kind == TY_VECTOR &&
                             target_ty->size == operand->type->size);
            if (!same_agg) {
                parse_error(p, loc, "invalid cast involving non-scalar type");
            }
        }
        /* -Wcast-qual: check explicit pointer cast discarding const/volatile qualifiers */
        if ((p->diags->warn_flags & ZEUS_WARN_CAST_QUAL) != 0u &&
            operand->type->kind == TY_PTR && target_ty->kind == TY_PTR &&
            operand->type->base != NULL && target_ty->base != NULL &&
            !is_null_ptr_const(operand)) {
            const ZeusType *sb = operand->type->base;
            const ZeusType *db = target_ty->base;
            if (sb->is_const && !db->is_const) {
                (void)zeus_diag_warnf(p->diags, ZEUS_WARN_CAST_QUAL, "cast-qual", loc,
                                     "cast discards 'const' qualifier from pointer target type");
            } else if (sb->is_volatile && !db->is_volatile) {
                (void)zeus_diag_warnf(p->diags, ZEUS_WARN_CAST_QUAL, "cast-qual", loc,
                                     "cast discards 'volatile' qualifier from pointer target type");
            } else if (sb->kind == TY_PTR && db->kind == TY_PTR) {
                /* Multi-level pointer cast: check inner qualifiers dropped (or unsafely added
                 * without const on outer levels per GCC/Clang -Wcast-qual). */
                bool outer_all_const = db->is_const;
                const ZeusType *si = sb->base;
                const ZeusType *di = db->base;
                for (uint32_t lvl = 0u; lvl < 8u && si != NULL && di != NULL; lvl++) {
                    if (si->is_const && !di->is_const) {
                        (void)zeus_diag_warnf(p->diags, ZEUS_WARN_CAST_QUAL, "cast-qual", loc,
                                             "cast discards 'const' qualifier from pointer target type");
                        break;
                    }
                    if (si->is_volatile && !di->is_volatile) {
                        (void)zeus_diag_warnf(p->diags, ZEUS_WARN_CAST_QUAL, "cast-qual", loc,
                                             "cast discards 'volatile' qualifier from pointer target type");
                        break;
                    }
                    if (!outer_all_const && !si->is_const && di->is_const) {
                        (void)zeus_diag_warnf(p->diags, ZEUS_WARN_CAST_QUAL, "cast-qual", loc,
                                             "cast adds 'const' qualifier unsafely across pointer indirection");
                        break;
                    }
                    if (si->kind != TY_PTR || di->kind != TY_PTR) { break; }
                    outer_all_const = outer_all_const && di->is_const;
                    si = si->base;
                    di = di->base;
                }
            }
        }
        /* -Wredundant-cast: warn on explicit cast to identical canonical type (excluding (void) and NULL) */
        if ((p->diags->warn_flags & ZEUS_WARN_REDUNDANT_CAST) != 0u &&
            target_ty->kind != TY_VOID &&
            operand->type != NULL && operand->type->kind != TY_NULLPTR &&
            !(target_ty->kind == TY_PTR && is_null_ptr_const(operand)) &&
            cast_types_identical_redundant(target_ty, operand->type, 0u)) {
            (void)zeus_diag_warnf(p->diags, ZEUS_WARN_REDUNDANT_CAST, "redundant-cast", loc,
                                  "redundant cast to the same type");
        }
        /* C11 6.5.4p2: cast result has unqualified type */
        target_ty = unqual_type(p, target_ty);
        ZeusExpr *c = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        c->kind = EXPR_CAST;
        c->loc = loc;
        c->type = target_ty;
        c->cast.operand = operand;
        return c;
    }
    return parse_unary(p);
}

static ZeusExpr *parse_unary(Parser *p) {
    while (peek(p)->kind == TOK_IDENT && tok_is_ident_str(peek(p), "__extension__")) {
        (void)advance(p);
    }
    const ZeusToken *t = peek(p);
    if (!enter_depth(p)) {
        return parse_postfix(p);
    }

    ZeusExpr *res = NULL;
    if (match(p, TOK_KW_SIZEOF)) {
        uint64_t sz = 0u;
        if (peek(p)->kind == TOK_LPAREN && is_typename_start(p, peek_at(p, 1u))) {
            (void)advance(p);
            ZeusType *ty = refresh_tag_type(parse_type_name(p));
            (void)expect(p, TOK_RPAREN, "')'");
            if (ty->kind == TY_FUNC) {
                parse_error(p, tok_loc(p, t), "cannot apply 'sizeof' to function type");
            } else if (ty->kind == TY_VOID || ty->is_incomplete) {
                parse_error(p, tok_loc(p, t), "invalid application of 'sizeof' to incomplete type");
            }
            sz = ty->size;
        } else {
            ZeusExpr *sub = parse_unary(p);
            if (sub->type != NULL) { (void)refresh_tag_type(sub->type); }
            if (sub->kind == EXPR_MEMBER && sub->member.field != NULL &&
                sub->member.field->is_bitfield) {
                parse_error(p, tok_loc(p, t), "cannot apply 'sizeof' to a bit-field");
            } else if (sub->type != NULL && sub->type->kind == TY_FUNC) {
                parse_error(p, tok_loc(p, t), "cannot apply 'sizeof' to function type");
            } else if (sub->kind != EXPR_STR_LIT && sub->type != NULL &&
                       (sub->type->kind == TY_VOID || sub->type->is_incomplete)) {
                parse_error(p, tok_loc(p, t), "invalid application of 'sizeof' to incomplete type");
            }
            if (sub->kind == EXPR_STR_LIT) {
                sz = (uint64_t)sub->str_val.len + 1u;
            } else {
                sz = sub->type != NULL ? sub->type->size : 0u;
            }
        }
        res = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        res->kind = EXPR_INT_LIT;
        res->loc = tok_loc(p, t);
        res->type = get_size_t_type(p);
        res->int_val = sz;
    } else if (match(p, TOK_KW_ALIGNOF) ||
               (t->kind == TOK_IDENT && (tok_is_ident_str(t, "__alignof__") || tok_is_ident_str(t, "__alignof")))) {
        bool is_gnu_alignof = (t->kind == TOK_IDENT);
        if (is_gnu_alignof) { (void)advance(p); }
        uint64_t al = 1u;
        if (peek(p)->kind == TOK_LPAREN && is_typename_start(p, peek_at(p, 1u))) {
            (void)advance(p);
            ZeusType *ty = refresh_tag_type(parse_type_name(p));
            (void)expect(p, TOK_RPAREN, "')'");
            if (!is_gnu_alignof && (ty->kind == TY_VOID || ty->kind == TY_FUNC || ty->is_incomplete)) {
                parse_error(p, tok_loc(p, t), "invalid application of '_Alignof' to incomplete or function type");
            }
            al = ty->align > 0u ? ty->align : 1u;
        } else if (is_gnu_alignof) {
            ZeusExpr *sub = parse_unary(p);
            if (sub->type != NULL) {
                (void)refresh_tag_type(sub->type);
                al = sub->type->align > 0u ? sub->type->align : 1u;
            }
        } else {
            (void)expect(p, TOK_LPAREN, "'('");
            ZeusType *ty = refresh_tag_type(parse_type_name(p));
            (void)expect(p, TOK_RPAREN, "')'");
            if (ty->kind == TY_VOID || ty->kind == TY_FUNC || ty->is_incomplete) {
                parse_error(p, tok_loc(p, t), "invalid application of '_Alignof' to incomplete or function type");
            }
            al = ty->align;
        }
        res = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        res->kind = EXPR_INT_LIT;
        res->loc = tok_loc(p, t);
        res->type = get_size_t_type(p);
        res->int_val = al;
    } else if (match(p, TOK_LAND)) {
        if (p->cur_func == NULL) {
            parse_error(p, tok_loc(p, t), "label address '&&' outside function");
        }
        ZeusStr lname = {NULL, 0u, 0u};
        if (peek(p)->kind != TOK_IDENT) {
            parse_error(p, tok_loc(p, peek(p)), "expected label name after '&&'");
        } else {
            lname = advance(p)->text;
            if (p->cur_func != NULL) {
                LabelRec *rec = find_or_add_label(p, lname, tok_loc(p, t));
                rec->used = true;
                p->cur_func->has_computed_goto = true;
            }
        }
        res = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        res->kind = EXPR_LABEL_ADDR;
        res->loc = tok_loc(p, t);
        res->type = make_ptr_type(p, p->ty_void);
        res->label_addr.name = lname;
        res->label_addr.owner_func = p->cur_func;
    } else if (match(p, TOK_PLUS)) {
        ZeusExpr *sub = decay_expr(p, parse_cast(p));
        if (!zeus_type_is_arith(sub->type)) {
            parse_error(p, tok_loc(p, t), "invalid operand to unary '+'");
        }
        ZeusType *ty = expr_promoted_type(p, sub);
        res = make_cast(p, sub, ty);
    } else if (match(p, TOK_MINUS)) {
        ZeusExpr *sub = decay_expr(p, parse_cast(p));
        if (!zeus_type_is_arith(sub->type)) {
            parse_error(p, tok_loc(p, t), "invalid operand to unary '-'");
        }
        ZeusType *ty = expr_promoted_type(p, sub);
        sub = make_cast(p, sub, ty);
        res = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        res->kind = EXPR_UNARY;
        res->loc = tok_loc(p, t);
        res->type = ty;
        res->unary.op = UN_NEG;
        res->unary.operand = sub;
    } else if (match(p, TOK_TILDE)) {
        ZeusExpr *sub = decay_expr(p, parse_cast(p));
        if (!zeus_type_is_integer(sub->type)) {
            parse_error(p, tok_loc(p, t), "invalid operand to '~'");
        }
        ZeusType *ty = expr_promoted_type(p, sub);
        sub = make_cast(p, sub, ty);
        res = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        res->kind = EXPR_UNARY;
        res->loc = tok_loc(p, t);
        res->type = ty;
        res->unary.op = UN_BITNOT;
        res->unary.operand = sub;
    } else if (match(p, TOK_BANG)) {
        ZeusExpr *sub = decay_expr(p, parse_cast(p));
        if (!zeus_type_is_scalar(sub->type)) {
            parse_error(p, tok_loc(p, t), "invalid operand to '!' (requires scalar type)");
        }
        res = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        res->kind = EXPR_UNARY;
        res->loc = tok_loc(p, t);
        res->type = p->ty_int;
        res->unary.op = UN_LOGNOT;
        res->unary.operand = sub;
    } else if (match(p, TOK_STAR)) {
        ZeusExpr *sub = decay_expr(p, parse_cast(p));
        if (sub->type->kind != TY_PTR || sub->type->base == NULL) {
            parse_error(p, tok_loc(p, t), "cannot dereference non-pointer type");
            res = sub;
        } else {
            res = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
            res->kind = EXPR_UNARY;
            res->loc = tok_loc(p, t);
            res->type = refresh_tag_type(sub->type->base);
            res->unary.op = UN_DEREF;
            res->unary.operand = sub;
        }
    } else if (match(p, TOK_AMP)) {
        ZeusExpr *sub = parse_cast(p);
        ZeusType *addr_target_ty = sub->type;
        if (sub->kind == EXPR_STR_LIT) {
            /* ISO C11 §6.5.1p4 & §6.5.3.2: string literals are array lvalues (char[N]),
             * so &"..." has type char (*)[N] (or wchar_t/char16_t/char32_t (*)[N]). */
            ZeusType *elem_ty = (sub->type != NULL && sub->type->base != NULL)
                                    ? sub->type->base
                                    : p->ty_char;
            uint64_t elem_sz = elem_ty->size > 0u ? elem_ty->size : 1u;
            uint64_t arr_len = ((uint64_t)sub->str_val.len + 1u) / elem_sz;
            addr_target_ty = make_array_type(p, elem_ty, arr_len, false, tok_loc(p, t));
        } else if (!is_lvalue(sub) && sub->type->kind != TY_FUNC) {
            parse_error(p, tok_loc(p, t), "cannot take address of rvalue");
        } else if (sub->kind == EXPR_MEMBER && sub->member.field != NULL &&
                   sub->member.field->is_bitfield) {
            parse_error(p, tok_loc(p, t), "cannot take address of bit-field");
        } else if (sub->kind == EXPR_VAR && sub->var != NULL && sub->var->is_register) {
            parse_error(p, tok_loc(p, t), "cannot take address of register variable");
        }
        res = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        res->kind = EXPR_UNARY;
        res->loc = tok_loc(p, t);
        res->type = make_ptr_type(p, addr_target_ty);
        res->unary.op = UN_ADDR;
        res->unary.operand = sub;
    } else if (match(p, TOK_INC) || match(p, TOK_DEC)) {
        bool is_inc = t->kind == TOK_INC;
        ZeusExpr *sub = parse_unary(p);
        if (!is_lvalue(sub) || sub->type->kind == TY_ARRAY || sub->type->kind == TY_FUNC ||
            sub->type->kind == TY_NULLPTR) {
            parse_error(p, tok_loc(p, t), "operand of prefix increment/decrement must be a modifiable lvalue");
        } else if (sub->type->is_const) {
            parse_error(p, tok_loc(p, t), "cannot modify const-qualified object");
        }
        res = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        res->kind = EXPR_UNARY;
        res->loc = tok_loc(p, t);
        res->type = unqual_type(p, sub->type);
        res->unary.op = is_inc ? UN_PRE_INC : UN_PRE_DEC;
        res->unary.operand = sub;
    } else {
        res = parse_postfix(p);
    }

    leave_depth(p);
    return res;
}

static const uint8_t k_binop_prec[128] = {
    [TOK_STAR] = 10u,    [TOK_SLASH] = 10u,  [TOK_PERCENT] = 10u,
    [TOK_PLUS] = 9u,     [TOK_MINUS] = 9u,
    [TOK_SHL] = 8u,      [TOK_SHR] = 8u,
    [TOK_LT] = 7u,       [TOK_LE] = 7u,      [TOK_GT] = 7u, [TOK_GE] = 7u,
    [TOK_EQ] = 6u,       [TOK_NE] = 6u,
    [TOK_AMP] = 5u,
    [TOK_CARET] = 4u,
    [TOK_PIPE] = 3u,
    [TOK_LAND] = 2u,
    [TOK_LOR] = 1u
};

static const uint8_t k_binop_op[128] = {
    [TOK_STAR] = BIN_MUL,    [TOK_SLASH] = BIN_DIV,  [TOK_PERCENT] = BIN_MOD,
    [TOK_PLUS] = BIN_ADD,    [TOK_MINUS] = BIN_SUB,
    [TOK_SHL] = BIN_SHL,     [TOK_SHR] = BIN_SHR,
    [TOK_LT] = BIN_LT,       [TOK_LE] = BIN_LE,      [TOK_GT] = BIN_GT, [TOK_GE] = BIN_GE,
    [TOK_EQ] = BIN_EQ,       [TOK_NE] = BIN_NE,
    [TOK_AMP] = BIN_BITAND,
    [TOK_CARET] = BIN_BITXOR,
    [TOK_PIPE] = BIN_BITOR,
    [TOK_LAND] = BIN_LOGAND,
    [TOK_LOR] = BIN_LOGOR
};

static inline int binop_precedence(ZeusTokenKind k, ZeusBinOp *out_op) {
    unsigned uk = (unsigned)k;
    if (uk >= 128u) { return 0; }
    uint8_t pr = k_binop_prec[uk];
    if (pr != 0u) {
        *out_op = (ZeusBinOp)k_binop_op[uk];
    }
    return (int)pr;
}

static ZeusExpr *build_binary(Parser *p, ZeusSourceLoc loc, ZeusBinOp op, ZeusExpr *lhs, ZeusExpr *rhs) {
    if (lhs->type == p->ty_int && rhs->type == p->ty_int &&
        lhs->kind != EXPR_MEMBER && rhs->kind != EXPR_MEMBER) {
        ZeusExpr *e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        e->kind = EXPR_BINARY;
        e->loc = loc;
        e->type = p->ty_int;
        e->binary.op = op;
        e->binary.lhs = lhs;
        e->binary.rhs = rhs;
        return e;
    }
    lhs = decay_expr(p, lhs);
    rhs = decay_expr(p, rhs);

    if (lhs->type->kind == TY_VOID || rhs->type->kind == TY_VOID) {
        parse_error(p, loc, "invalid use of void expression");
    }

    if (op == BIN_LOGAND || op == BIN_LOGOR) {
        if (!zeus_type_is_scalar(lhs->type) || !zeus_type_is_scalar(rhs->type)) {
            parse_error(p, loc, "logical operator requires scalar operands");
        }
        ZeusExpr *e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        e->kind = EXPR_BINARY;
        e->loc = loc;
        e->type = p->ty_int;
        e->binary.op = op;
        e->binary.lhs = lhs;
        e->binary.rhs = rhs;
        return e;
    }

    if (op == BIN_ADD) {
        if (lhs->type->kind == TY_PTR && rhs->type->kind == TY_PTR) {
            parse_error(p, loc, "invalid operands to binary '+' (cannot add two pointers)");
        }
        if (lhs->type->kind == TY_PTR && zeus_type_is_integer(rhs->type)) {
            return make_ptr_add(p, loc, lhs, rhs, false);
        }
        if (rhs->type->kind == TY_PTR && zeus_type_is_integer(lhs->type)) {
            return make_ptr_add(p, loc, rhs, lhs, false);
        }
    }
    if (op == BIN_SUB) {
        if (lhs->type->kind == TY_PTR && zeus_type_is_integer(rhs->type)) {
            return make_ptr_add(p, loc, lhs, rhs, true);
        }
        if (lhs->type->kind == TY_PTR && rhs->type->kind == TY_PTR) {
            const ZeusType *lb = lhs->type->base;
            const ZeusType *rb = rhs->type->base;
            if (lb != NULL && rb != NULL && lb != rb) {
                ZeusType la = *lb;
                ZeusType rbt = *rb;
                la.is_const = la.is_volatile = la.is_restrict = false;
                rbt.is_const = rbt.is_volatile = rbt.is_restrict = false;
                bool ok_sub = zeus_types_compatible(&la, &rbt);
                if (!ok_sub && la.kind == TY_ENUM && rbt.kind == TY_ENUM &&
                    la.tag.ptr == rbt.tag.ptr && la.size == rbt.size &&
                    la.is_unsigned == rbt.is_unsigned) {
                    ok_sub = true;
                }
                if (!ok_sub) {
                    parse_error(p, loc, "pointers to incompatible types in subtraction");
                }
            }
            ZeusType *diff_ty = get_ptrdiff_t_type(p);
            ZeusExpr *sub = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
            sub->kind = EXPR_BINARY;
            sub->loc = loc;
            sub->type = diff_ty;
            sub->binary.op = BIN_SUB;
            sub->binary.lhs = make_cast(p, lhs, diff_ty);
            sub->binary.rhs = make_cast(p, rhs, diff_ty);
            uint64_t elem_sz = lhs->type->base != NULL && lhs->type->base->size > 0u
                                   ? lhs->type->base->size
                                   : 1u;
            if (elem_sz > 1u) {
                ZeusExpr *sz_lit = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
                sz_lit->kind = EXPR_INT_LIT;
                sz_lit->loc = loc;
                sz_lit->type = diff_ty;

                ZeusExpr *div = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
                div->kind = EXPR_BINARY;
                div->loc = loc;
                div->type = diff_ty;
                div->binary.lhs = sub;
                div->binary.rhs = sz_lit;
                if ((elem_sz & (elem_sz - 1u)) == 0u) {
                    /* C11 §6.5.6p9: pointer difference is an exact multiple of elem_sz,
                     * so arithmetic right shift is exact for power-of-2 element sizes. */
                    uint64_t sh = 0u;
                    while ((elem_sz >> sh) > 1u) { sh++; }
                    sz_lit->int_val = sh;
                    div->binary.op = BIN_SHR;
                } else {
                    sz_lit->int_val = elem_sz;
                    div->binary.op = BIN_DIV;
                }
                return div;
            }
            return sub;
        }
    }

    if (op >= BIN_EQ && op <= BIN_GE &&
        (lhs->type->kind == TY_PTR || rhs->type->kind == TY_PTR ||
         lhs->type->kind == TY_NULLPTR || rhs->type->kind == TY_NULLPTR)) {
        if ((lhs->type->kind == TY_NULLPTR || rhs->type->kind == TY_NULLPTR) &&
            op != BIN_EQ && op != BIN_NE) {
            parse_error(p, loc, "invalid relational comparison with 'nullptr_t'");
        }
        ZeusType *ptr_ty = lhs->type->kind == TY_PTR
                              ? lhs->type
                              : (rhs->type->kind == TY_PTR ? rhs->type : p->ty_nullptr);
        ZeusExpr *e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        e->kind = EXPR_BINARY;
        e->loc = loc;
        e->type = p->ty_int;
        e->binary.op = op;
        e->binary.lhs = make_cast(p, lhs, ptr_ty);
        e->binary.rhs = make_cast(p, rhs, ptr_ty);
        return e;
    }

    if (lhs->type->kind == TY_NULLPTR || rhs->type->kind == TY_NULLPTR) {
        parse_error(p, loc, "invalid operands of type 'nullptr_t' to binary operator");
        ZeusExpr *e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        e->kind = EXPR_INT_LIT;
        e->loc = loc;
        e->type = p->ty_int;
        return e;
    }

    if (op == BIN_SHL || op == BIN_SHR) {
        ZeusType *lty = expr_promoted_type(p, lhs);
        ZeusType *rty = expr_promoted_type(p, rhs);
        ZeusExpr *e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        e->kind = EXPR_BINARY;
        e->loc = loc;
        e->type = lty;
        e->binary.op = op;
        e->binary.lhs = make_cast(p, lhs, lty);
        e->binary.rhs = make_cast(p, rhs, rty);
        return e;
    }

    ZeusType *common = usual_arith_type_expr(p, lhs, rhs);
    ZeusExpr *e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
    e->kind = EXPR_BINARY;
    e->loc = loc;
    e->type = (op >= BIN_EQ && op <= BIN_GE) ? p->ty_int : common;
    e->binary.op = op;
    e->binary.lhs = make_cast(p, lhs, common);
    e->binary.rhs = make_cast(p, rhs, common);
    return e;
}

static ZeusExpr *parse_binary(Parser *p, int min_prec) {
    ZeusExpr *lhs = parse_cast(p);
    uint32_t chain = 0u;
    for (;;) {
        ZeusBinOp op = BIN_ADD;
        int prec = binop_precedence(peek(p)->kind, &op);
        if (prec < min_prec) {
            break;
        }
        ZeusSourceLoc loc = tok_loc(p, advance(p));
        if (++chain > ZEUS_MAX_PARSE_DEPTH) {
            parse_error(p, loc, "maximum binary expression chain depth exceeded");
            break;
        }
        ZeusExpr *rhs = parse_binary(p, prec + 1);
        lhs = build_binary(p, loc, op, lhs, rhs);
    }
    return lhs;
}

bool is_null_ptr_const(const ZeusExpr *e) {
    if (e == NULL) { return false; }
    if (e->type != NULL && e->type->kind == TY_NULLPTR) {
        return true;
    }
    int64_t iv = 0;
    if (zeus_type_is_integer(e->type) && zeus_eval_const_int(e, NULL, &iv) && iv == 0) {
        return true;
    }
    if (e->kind == EXPR_CAST && e->type != NULL && e->type->kind == TY_PTR &&
        e->type->base != NULL && e->type->base->kind == TY_VOID &&
        !e->type->base->is_const && !e->type->base->is_volatile &&
        !e->type->base->is_restrict && !e->type->base->is_atomic &&
        e->cast.operand != NULL && zeus_type_is_integer(e->cast.operand->type) &&
        zeus_eval_const_int(e->cast.operand, NULL, &iv) && iv == 0) {
        return true;
    }
    return false;
}

static ZeusType *composite_ptr_target(Parser *p, const ZeusType *a, const ZeusType *b) {
    if (a == NULL) { return b != NULL ? clone_type(p->arena, b) : p->ty_void; }
    if (b == NULL) { return clone_type(p->arena, a); }
    const ZeusType *chosen = a;
    if (a->kind == TY_ARRAY && b->kind == TY_ARRAY && a->is_incomplete && !b->is_incomplete) {
        chosen = b;
    }
    ZeusType *res = clone_type(p->arena, chosen);
    res->is_const = a->is_const || b->is_const;
    res->is_volatile = a->is_volatile || b->is_volatile;
    res->is_restrict = a->is_restrict || b->is_restrict;
    res->is_atomic = a->is_atomic || b->is_atomic;
    return res;
}

ZeusExpr *parse_ternary(Parser *p) {
    ZeusExpr *cond = parse_binary(p, 1);
    if (!match(p, TOK_QUESTION)) {
        return cond;
    }
    if (!enter_depth(p)) {
        return cond;
    }
    uint32_t q_tok_idx = (uint32_t)(p->pos - 1u);
    ZeusSourceLoc loc = tok_loc(p, &p->tokens[q_tok_idx]);
    ZeusExpr *cond_d = decay_expr(p, cond);
    if (!zeus_type_is_scalar(cond_d->type)) {
        parse_error(p, loc, "controlling expression requires scalar type");
    }
    uint32_t then_start = (uint32_t)p->pos;
    ZeusExpr *then_e = decay_expr(p, parse_expr(p));
    uint32_t then_end = (uint32_t)p->pos;
    (void)expect(p, TOK_COLON, "':'");
    uint32_t else_start = (uint32_t)p->pos;
    ZeusExpr *else_e = decay_expr(p, parse_ternary(p));
    uint32_t else_end = (uint32_t)p->pos;

    if (!p->had_error) {
        parser_check_duplicated_ternary(p, q_tok_idx, then_start, then_end,
                                        else_start, else_end, loc, then_e, else_e);
    }

    ZeusType *res_ty = then_e->type;
    if (zeus_type_is_arith(then_e->type) && zeus_type_is_arith(else_e->type)) {
        res_ty = usual_arith_type_expr(p, then_e, else_e);
        then_e = make_cast(p, then_e, res_ty);
        else_e = make_cast(p, else_e, res_ty);
    } else if (then_e->type->kind == TY_PTR && else_e->type->kind == TY_PTR) {
        /* C11 6.5.15p6: composite pointer type with merged pointee qualifiers & null-ptr rules */
        bool t_npc = is_null_ptr_const(then_e);
        bool e_npc = is_null_ptr_const(else_e);
        ZeusType *tb = then_e->type->base;
        ZeusType *eb = else_e->type->base;
        ZeusType *res_base = NULL;
        if (t_npc && !e_npc) {
            res_base = composite_ptr_target(p, eb, tb);
        } else if (e_npc && !t_npc) {
            res_base = composite_ptr_target(p, tb, eb);
        } else if (tb != NULL && tb->kind == TY_VOID) {
            res_base = composite_ptr_target(p, tb, eb);
        } else if (eb != NULL && eb->kind == TY_VOID) {
            res_base = composite_ptr_target(p, eb, tb);
        } else {
            res_base = composite_ptr_target(p, tb, eb);
        }
        res_ty = make_ptr_type(p, res_base);
        then_e = make_cast(p, then_e, res_ty);
        else_e = make_cast(p, else_e, res_ty);
    } else if (then_e->type->kind == TY_PTR &&
               (zeus_type_is_integer(else_e->type) || else_e->type->kind == TY_NULLPTR)) {
        /* C11 6.5.15p6 / C23: pointer : null-pointer-constant / nullptr -> pointer type */
        res_ty = then_e->type;
        else_e = make_cast(p, else_e, res_ty);
    } else if ((zeus_type_is_integer(then_e->type) || then_e->type->kind == TY_NULLPTR) &&
               else_e->type->kind == TY_PTR) {
        /* C11 6.5.15p6 / C23: null-pointer-constant / nullptr : pointer -> pointer type */
        res_ty = else_e->type;
        then_e = make_cast(p, then_e, res_ty);
    } else if (then_e->type->kind == TY_NULLPTR && else_e->type->kind == TY_NULLPTR) {
        res_ty = p->ty_nullptr;
    }

    ZeusExpr *e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
    e->kind = EXPR_TERNARY;
    e->loc = loc;
    e->type = res_ty;
    e->ternary.cond = decay_expr(p, cond);
    e->ternary.then_expr = then_e;
    e->ternary.else_expr = else_e;
    leave_depth(p);
    return e;
}

static bool match_assign_op(Parser *p, bool *is_compound, ZeusBinOp *op) {
    switch (peek(p)->kind) {
        case TOK_ASSIGN: *is_compound = false; *op = BIN_ADD; (void)advance(p); return true;
        case TOK_PLUS_ASSIGN: *is_compound = true; *op = BIN_ADD; (void)advance(p); return true;
        case TOK_MINUS_ASSIGN: *is_compound = true; *op = BIN_SUB; (void)advance(p); return true;
        case TOK_STAR_ASSIGN: *is_compound = true; *op = BIN_MUL; (void)advance(p); return true;
        case TOK_SLASH_ASSIGN: *is_compound = true; *op = BIN_DIV; (void)advance(p); return true;
        case TOK_PERCENT_ASSIGN: *is_compound = true; *op = BIN_MOD; (void)advance(p); return true;
        case TOK_SHL_ASSIGN: *is_compound = true; *op = BIN_SHL; (void)advance(p); return true;
        case TOK_SHR_ASSIGN: *is_compound = true; *op = BIN_SHR; (void)advance(p); return true;
        case TOK_AMP_ASSIGN: *is_compound = true; *op = BIN_BITAND; (void)advance(p); return true;
        case TOK_PIPE_ASSIGN: *is_compound = true; *op = BIN_BITOR; (void)advance(p); return true;
        case TOK_CARET_ASSIGN: *is_compound = true; *op = BIN_BITXOR; (void)advance(p); return true;
        default: return false;
    }
}

static bool type_has_const_member(const ZeusType *ty, uint32_t depth) {
    if (ty == NULL || depth > 32u) { return false; }
    if (ty->is_const) { return true; }
    if (ty->kind == TY_STRUCT || ty->kind == TY_UNION) {
        for (const ZeusField *f = ty->fields; f != NULL; f = f->next) {
            if (type_has_const_member(f->type, depth + 1u)) {
                return true;
            }
        }
    }
    return false;
}

ZeusExpr *parse_assign(Parser *p) {
    ZeusExpr *lhs = parse_ternary(p);
    bool is_compound = false;
    ZeusBinOp op = BIN_ADD;
    ZeusSourceLoc loc = tok_loc(p, peek(p));
    if (!match_assign_op(p, &is_compound, &op)) {
        return lhs;
    }
    if (!enter_depth(p)) {
        return lhs;
    }
    if (!is_lvalue(lhs) || lhs->type->kind == TY_ARRAY || lhs->type->kind == TY_FUNC) {
        parse_error(p, loc, "left-hand side of assignment must be a modifiable lvalue");
    } else if (lhs->type->is_const || type_has_const_member(lhs->type, 0u)) {
        parse_error(p, loc, "cannot assign to const-qualified object");
    }
    ZeusExpr *rhs = decay_expr(p, parse_assign(p));
    if (rhs->type->kind == TY_VOID) {
        parse_error(p, loc, "invalid use of void expression");
    }
    if (!is_compound) {
        check_assign_types(p, loc, lhs->type, rhs->type, rhs);
    }
    if (!is_compound && zeus_type_is_scalar(lhs->type)) {
        rhs = make_cast(p, rhs, unqual_type(p, lhs->type));
    }

    ZeusExpr *e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
    e->kind = EXPR_ASSIGN;
    e->loc = loc;
    e->type = unqual_type(p, lhs->type);
    e->assign.is_compound = is_compound;
    e->assign.op = op;
    e->assign.lhs = lhs;
    e->assign.rhs = rhs;
    leave_depth(p);
    return e;
}

ZeusExpr *parse_expr(Parser *p) {
    ZeusExpr *lhs = parse_assign(p);
    uint32_t chain = 0u;
    while (match(p, TOK_COMMA)) {
        ZeusSourceLoc loc = tok_loc(p, &p->tokens[p->pos - 1u]);
        if (++chain > ZEUS_MAX_PARSE_DEPTH) {
            parse_error(p, loc, "maximum comma expression chain depth exceeded");
            break;
        }
        parser_check_discarded_result(p, lhs);
        ZeusExpr *rhs = parse_assign(p);
        ZeusExpr *c = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
        c->kind = EXPR_COMMA;
        c->loc = loc;
        c->type = rhs->type;
        c->comma.lhs = lhs;
        c->comma.rhs = rhs;
        lhs = c;
    }
    return lhs;
}

/* ---------- Declarations & Statements ---------- */

