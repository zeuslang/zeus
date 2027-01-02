#include "frontend/parser_internal.h"

ZeusType *make_prim_type(ZeusArena *arena, ZeusTypeKind kind, uint64_t size,
                               uint32_t align, bool is_unsigned) {
    ZeusType *ty = ZEUS_ARENA_NEW(arena, ZeusType);
    ZEUS_ASSERT(ty != NULL);
    ty->kind = kind;
    ty->size = size;
    ty->align = align;
    ty->is_unsigned = is_unsigned;
    ty->is_complete = (kind != TY_VOID);
    return ty;
}

ZeusType *clone_type(ZeusArena *arena, const ZeusType *src) {
    ZeusType *t = ZEUS_ARENA_NEW(arena, ZeusType);
    ZEUS_ASSERT(t != NULL);
    *t = *src;
    t->ptr_cache = NULL;
    if (src->kind == TY_STRUCT || src->kind == TY_UNION || src->kind == TY_ENUM) {
        t->canon = src->canon != NULL ? src->canon : src;
    }
    return t;
}

ZeusType *refresh_tag_type(ZeusType *ty) {
    if (ty == NULL) { return NULL; }
    if (ty->kind == TY_ARRAY && ty->base != NULL) {
        ZeusType *eb = refresh_tag_type(ty->base);
        if (!ty->is_incomplete && eb != NULL && !eb->is_incomplete) {
            uint64_t new_size = ty->size;
            if (zeus_mul_u64(eb->size, ty->array_len, &new_size)) {
                ty->size = new_size;
            }
            if (eb->align > ty->align) { ty->align = eb->align; }
        }
        return ty;
    }
    if (ty->is_incomplete && ty->canon != NULL && ty->canon->is_complete) {
        ty->size = ty->canon->size;
        if (ty->canon->align > ty->align) { ty->align = ty->canon->align; }
        ty->fields = ty->canon->fields;
        ty->field_count = ty->canon->field_count;
        ty->field_hash = ty->canon->field_hash;
        ty->field_hash_mask = ty->canon->field_hash_mask;
        if (ty->kind == TY_ENUM) {
            ty->base = ty->canon->base;
            ty->is_unsigned = ty->canon->is_unsigned;
        }
        ty->is_complete = true;
        ty->is_incomplete = false;
    }
    return ty;
}


typedef struct TypeCloneMap {
    const ZeusType *inline_src[16];
    ZeusType *inline_dst[16];
    const ZeusType **src;
    ZeusType **dst;
    uint32_t count;
    uint32_t cap;
} TypeCloneMap;

static bool type_clone_map_put(TypeCloneMap *map, const ZeusType *s, ZeusType *d) {
    if (map->count >= map->cap) {
        if (map->cap > UINT32_MAX / 2u) { return false; }
        uint32_t new_cap = map->cap * 2u;
        if (map->src == map->inline_src) {
            const ZeusType **ns = (const ZeusType **)malloc((size_t)new_cap * sizeof(const ZeusType *));
            ZeusType **nd = (ZeusType **)malloc((size_t)new_cap * sizeof(ZeusType *));
            if (ns == NULL || nd == NULL) {
                free(ns);
                free(nd);
                return false;
            }
            memcpy(ns, map->inline_src, (size_t)map->count * sizeof(const ZeusType *));
            memcpy(nd, map->inline_dst, (size_t)map->count * sizeof(ZeusType *));
            map->src = ns;
            map->dst = nd;
            map->cap = new_cap;
        } else {
            const ZeusType **ns = (const ZeusType **)realloc(
                map->src, (size_t)new_cap * sizeof(const ZeusType *));
            if (ns == NULL) { return false; }
            map->src = ns;
            ZeusType **nd = (ZeusType **)realloc(map->dst, (size_t)new_cap * sizeof(ZeusType *));
            if (nd == NULL) { return false; }
            map->dst = nd;
            map->cap = new_cap;
        }
    }
    map->src[map->count] = s;
    map->dst[map->count] = d;
    map->count++;
    return true;
}

static ZeusType *clone_type_deep_rec(ZeusArena *arena, const ZeusType *src, TypeCloneMap *map) {
    if (src == NULL) { return NULL; }
    for (uint32_t i = 0u; i < map->count; i++) {
        if (map->src[i] == src) { return map->dst[i]; }
    }
    ZeusType *t = ZEUS_ARENA_NEW(arena, ZeusType);
    ZEUS_ASSERT(t != NULL);
    *t = *src;
    if (src->kind == TY_STRUCT || src->kind == TY_UNION) {
        t->field_hash = NULL;
        t->field_hash_mask = 0u;
    }
    if (!type_clone_map_put(map, src, t)) {
        return t;
    }
    if (src->kind == TY_PTR || src->kind == TY_ARRAY || src->kind == TY_VECTOR) {
        t->base = clone_type_deep_rec(arena, src->base, map);
    } else if (src->kind == TY_FUNC) {
        t->ret = clone_type_deep_rec(arena, src->ret, map);
        if (src->param_count > 0u && src->param_types != NULL) {
            t->param_types = ZEUS_ARENA_NEW_ARRAY(arena, ZeusType *, src->param_count);
            for (uint32_t i = 0u; i < src->param_count; i++) {
                t->param_types[i] = clone_type_deep_rec(arena, src->param_types[i], map);
            }
        }
    } else if (src->kind == TY_STRUCT || src->kind == TY_UNION) {
        t->canon = t;
        ZeusField *fh = NULL;
        ZeusField *ft = NULL;
        for (const ZeusField *f = src->fields; f != NULL; f = f->next) {
            ZeusField *nf = ZEUS_ARENA_NEW(arena, ZeusField);
            *nf = *f;
            nf->type = clone_type_deep_rec(arena, f->type, map);
            nf->next = NULL;
            if (fh == NULL) { fh = nf; ft = nf; }
            else { ft->next = nf; ft = nf; }
        }
        t->fields = fh;
    } else if (src->kind == TY_ENUM) {
        t->canon = t;
    }
    return t;
}

ZeusType *clone_type_deep(ZeusArena *arena, const ZeusType *src) {
    TypeCloneMap map;
    map.src = map.inline_src;
    map.dst = map.inline_dst;
    map.count = 0u;
    map.cap = 16u;
    ZeusType *res = clone_type_deep_rec(arena, src, &map);
    if (map.src != map.inline_src) {
        free(map.src);
        free(map.dst);
    }
    return res;
}


static uint32_t count_flat_fields(const ZeusType *ty, uint32_t depth, uint32_t *budget) {
    if (ty == NULL || depth >= 64u || *budget == 0u) { return 0u; }
    uint32_t cnt = 0u;
    for (const ZeusField *f = ty->fields; f != NULL; f = f->next) {
        if (*budget == 0u) { return cnt; }
        (*budget)--;
        if (f->name.ptr != NULL) {
            cnt++;
        } else if (f->type != NULL && f->type != ty &&
                   (f->type->kind == TY_STRUCT || f->type->kind == TY_UNION)) {
            cnt += count_flat_fields(f->type, depth + 1u, budget);
        }
    }
    return cnt;
}

static void insert_flat_fields(ZeusFieldSlot *tab, uint32_t mask, const ZeusType *ty,
                               uint64_t base_off, uint32_t depth, uint32_t *budget) {
    if (ty == NULL || depth >= 64u || *budget == 0u) { return; }
    for (ZeusField *f = ty->fields; f != NULL; f = f->next) {
        if (*budget == 0u) { return; }
        (*budget)--;
        if (f->name.ptr != NULL) {
            uint32_t idx = (uint32_t)((uintptr_t)f->name.ptr >> 4) & mask;
            while (tab[idx].name_ptr != NULL) {
                if (tab[idx].name_ptr == f->name.ptr) { break; }
                idx = (idx + 1u) & mask;
            }
            if (tab[idx].name_ptr == NULL) {
                tab[idx].name_ptr = f->name.ptr;
                tab[idx].field = f;
                tab[idx].total_offset = base_off + f->offset;
            }
        } else if (f->type != NULL && f->type != ty &&
                   (f->type->kind == TY_STRUCT || f->type->kind == TY_UNION)) {
            insert_flat_fields(tab, mask, f->type, base_off + f->offset, depth + 1u, budget);
        }
    }
}

static void build_field_hash(ZeusArena *arena, ZeusType *ty) {
    uint32_t budget = 65536u;
    uint32_t flat = count_flat_fields(ty, 0u, &budget);
    if (flat < 12u || budget == 0u) { return; }
    uint32_t cap = 32u;
    while (cap < flat * 2u) { cap *= 2u; }
    ZeusFieldSlot *tab = ZEUS_ARENA_NEW_ARRAY(arena, ZeusFieldSlot, cap);
    if (tab == NULL) { return; }
    uint32_t ins_budget = 65536u;
    insert_flat_fields(tab, cap - 1u, ty, 0u, 0u, &ins_budget);
    ty->field_hash = tab;
    ty->field_hash_mask = cap - 1u;
}

ZeusType *make_ptr_type(Parser *p, ZeusType *base) {
    ZeusType *ty = ZEUS_ARENA_NEW(p->arena, ZeusType);
    ZEUS_ASSERT(ty != NULL);
    ty->kind = TY_PTR;
    ty->size = p->target->ptr_size;
    ty->align = p->target->ptr_size;
    ty->is_unsigned = true;
    ty->is_complete = true;
    ty->base = base;
    return ty;
}

ZeusType *make_ptr_type_unqual(Parser *p, ZeusType *base) {
    if (!p->safec_mode && base != NULL && base->ptr_cache != NULL) {
        return base->ptr_cache;
    }
    ZeusType *ty = make_ptr_type(p, base);
    if (!p->safec_mode && base != NULL && p->arena == p->decl_arena) {
        base->ptr_cache = ty;
    }
    return ty;
}

ZeusType *make_array_type(Parser *p, ZeusType *base, uint64_t len, bool is_incomplete,
                          ZeusSourceLoc loc) {
    base = refresh_tag_type(base);
    ZeusType *ty = ZEUS_ARENA_NEW(p->arena, ZeusType);
    ZEUS_ASSERT(ty != NULL);
    ty->kind = TY_ARRAY;
    ty->base = base;
    ty->array_len = len;
    ty->is_incomplete = is_incomplete;
    ty->is_complete = !is_incomplete;
    ty->align = base != NULL && base->align > 0u ? base->align : 1u;
    if (!is_incomplete && base != NULL) {
        if (!zeus_mul_u64(base->size, len, &ty->size)) {
            zeus_diag_emit(p->diags, ZEUS_DIAG_ERROR, loc, "array size overflows 64-bit range");
            p->had_error = true;
            ty->size = 0u;
        }
    }
    return ty;
}

ZeusType *make_vector_type(Parser *p, ZeusType *base, uint8_t attr_kind,
                                  uint64_t attr_val, ZeusSourceLoc loc) {
    if (base == NULL || !zeus_type_is_arith(base) || base->size == 0u) {
        zeus_diag_emit(p->diags, ZEUS_DIAG_ERROR, loc,
                       "invalid vector element type (must be an integer or floating-point type)");
        p->had_error = true;
        return base != NULL ? base : p->ty_int;
    }
    uint64_t elem_count = 0u;
    if (attr_kind == 1u) {
        elem_count = attr_val;
    } else if (attr_kind == 2u) {
        if ((attr_val % base->size) != 0u) {
            zeus_diag_emit(p->diags, ZEUS_DIAG_ERROR, loc,
                           "vector_size must be a multiple of the base element size");
            p->had_error = true;
            return base;
        }
        elem_count = attr_val / base->size;
    } else {
        return base;
    }
    uint64_t sz = 0u;
    if (elem_count == 0u || !zeus_mul_u64(base->size, elem_count, &sz) ||
        sz == 0u || sz > (UINT64_C(1) << 24)) {
        zeus_diag_emit(p->diags, ZEUS_DIAG_ERROR, loc, "invalid vector size");
        p->had_error = true;
        return base;
    }
    uint32_t al = 1u;
    while (al < 64u && (uint64_t)al < sz) {
        al <<= 1u;
    }
    if (al < base->align) {
        al = base->align;
    }

    ZeusType *elem = base;
    if (base->is_const || base->is_volatile || base->is_restrict || base->is_atomic) {
        elem = clone_type(p->arena, base);
        elem->is_const = false;
        elem->is_volatile = false;
        elem->is_restrict = false;
        elem->is_atomic = false;
    }

    ZeusType *ty = ZEUS_ARENA_NEW(p->arena, ZeusType);
    ZEUS_ASSERT(ty != NULL);
    ty->kind = TY_VECTOR;
    ty->base = elem;
    ty->array_len = elem_count;
    ty->size = sz;
    ty->align = al;
    ty->is_complete = true;
    ty->is_incomplete = false;
    ty->is_const = base->is_const;
    ty->is_volatile = base->is_volatile;
    ty->is_atomic = base->is_atomic;
    return ty;
}


ZeusType *get_builtin_va_list_type(Parser *p) {
    if (p->ty_va_list != NULL) {
        return p->ty_va_list;
    }
    if (p->target->abi == ZEUS_ABI_ARM64_LINUX) {
        ZeusType *va = ZEUS_ARENA_NEW(p->arena, ZeusType);
        ZEUS_ASSERT(va != NULL);
        va->kind = TY_STRUCT;
        va->tag = zeus_intern(p->interner, "__va_list");
        va->size = 32u;
        va->align = 8u;
        va->is_complete = true;
        va->canon = va;
        ZeusType *vp = make_ptr_type(p, p->ty_void);
        const char *fnames[5] = {
            "__stack", "__gr_top", "__vr_top", "__gr_offs", "__vr_offs"
        };
        ZeusType *ftypes[5] = { vp, vp, vp, p->ty_int, p->ty_int };
        uint64_t foffs[5] = { 0u, 8u, 16u, 24u, 28u };
        ZeusField *head = NULL;
        ZeusField *tail = NULL;
        for (uint32_t fi = 0u; fi < 5u; fi++) {
            ZeusField *f = ZEUS_ARENA_NEW(p->arena, ZeusField);
            ZEUS_ASSERT(f != NULL);
            f->name = zeus_intern(p->interner, fnames[fi]);
            f->type = ftypes[fi];
            f->offset = foffs[fi];
            if (tail != NULL) { tail->next = f; }
            else { head = f; }
            tail = f;
        }
        va->fields = head;
        va->field_count = 5u;
        p->ty_va_list = va;
    } else if (p->target->abi == ZEUS_ABI_X86_64_SYSV) {
        ZeusType *tag = ZEUS_ARENA_NEW(p->arena, ZeusType);
        ZEUS_ASSERT(tag != NULL);
        tag->kind = TY_STRUCT;
        tag->tag = zeus_intern(p->interner, "__va_list_tag");
        tag->size = 24u;
        tag->align = 8u;
        tag->is_complete = true;
        tag->canon = tag;
        ZeusType *vp = make_ptr_type(p, p->ty_void);
        const char *fnames[4] = {
            "gp_offset", "fp_offset", "overflow_arg_area", "reg_save_area"
        };
        ZeusType *ftypes[4] = { p->ty_uint, p->ty_uint, vp, vp };
        uint64_t foffs[4] = { 0u, 4u, 8u, 16u };
        ZeusField *head = NULL;
        ZeusField *tail = NULL;
        for (uint32_t fi = 0u; fi < 4u; fi++) {
            ZeusField *f = ZEUS_ARENA_NEW(p->arena, ZeusField);
            ZEUS_ASSERT(f != NULL);
            f->name = zeus_intern(p->interner, fnames[fi]);
            f->type = ftypes[fi];
            f->offset = foffs[fi];
            if (tail != NULL) { tail->next = f; }
            else { head = f; }
            tail = f;
        }
        tag->fields = head;
        tag->field_count = 4u;
        ZeusType *arr = ZEUS_ARENA_NEW(p->arena, ZeusType);
        ZEUS_ASSERT(arr != NULL);
        arr->kind = TY_ARRAY;
        arr->base = tag;
        arr->array_len = 1u;
        arr->size = 24u;
        arr->align = 8u;
        arr->is_complete = true;
        p->ty_va_list = arr;
    } else {
        p->ty_va_list = make_ptr_type(p, p->ty_void);
    }
    return p->ty_va_list;
}


ZeusType *composite_type(Parser *p, ZeusType *a, ZeusType *b) {
    a = refresh_tag_type(a);
    b = refresh_tag_type(b);
    if (a == NULL) { return b; }
    if (b == NULL || a == b) { return a; }
    if (a->kind == TY_ARRAY && b->kind == TY_ARRAY) {
        ZeusType *eb = composite_type(p, a->base, b->base);
        ZeusType *chosen = (a->is_incomplete && !b->is_incomplete) ? b : a;
        uint64_t want_size = chosen->size;
        uint32_t want_align = chosen->align;
        if (a->align > want_align) { want_align = a->align; }
        if (b->align > want_align) { want_align = b->align; }
        if (!chosen->is_incomplete && eb != NULL) {
            (void)zeus_mul_u64(eb->size, chosen->array_len, &want_size);
            if (eb->align > want_align) { want_align = eb->align; }
        }
        if (chosen == a && chosen->base == eb &&
            chosen->size == want_size && chosen->align == want_align) {
            return a;
        }
        ZeusType *res = clone_type(p->decl_arena, chosen);
        res->base = eb;
        if (!res->is_incomplete && eb != NULL) {
            res->size = want_size;
        }
        res->align = want_align;
        return res;
    }
    if (a->kind == TY_PTR && b->kind == TY_PTR) {
        ZeusType *tb = composite_type(p, a->base, b->base);
        if (tb == a->base && a->align >= b->align) { return a; }
        ZeusType *res = clone_type(p->decl_arena, a);
        res->base = tb;
        if (b->align > res->align) { res->align = b->align; }
        return res;
    }
    if (a->kind == TY_FUNC && b->kind == TY_FUNC) {
        return (a->is_unspecified_params && !b->is_unspecified_params) ? b : a;
    }
    if (a->is_incomplete && !b->is_incomplete) {
        if (a->align > b->align) {
            ZeusType *res = clone_type(p->decl_arena, b);
            res->align = a->align;
            return res;
        }
        return b;
    }
    if (b->align > a->align) {
        ZeusType *res = clone_type(p->decl_arena, a);
        res->align = b->align;
        return res;
    }
    return a;
}


static bool is_typename_start_at(const Parser *p, size_t off) {
    const ZeusToken *t = peek_at(p, off);
    /* Peek past leading [[...]] attributes and __extension__ to see if a declaration follows */
    for (;;) {
        if (t->kind == TOK_LBRACKET && peek_at(p, off + 1u)->kind == TOK_LBRACKET) {
            off += 2u;
            int bdepth = 2;
            while (peek_at(p, off)->kind != TOK_EOF && bdepth > 0) {
                ZeusTokenKind k = peek_at(p, off)->kind;
                if (k == TOK_LBRACKET) { bdepth++; }
                else if (k == TOK_RBRACKET) { bdepth--; }
                off++;
            }
            t = peek_at(p, off);
        } else if (t->kind == TOK_IDENT && tok_is_ident_str(t, "__extension__")) {
            off++;
            t = peek_at(p, off);
        } else if (t->kind == TOK_IDENT &&
                   (tok_is_ident_str(t, "__attribute__") ||
                    tok_is_ident_str(t, "__attribute")) &&
                   peek_at(p, off + 1u)->kind == TOK_LPAREN) {
            off++;
            int pdepth = 0;
            do {
                ZeusTokenKind k = peek_at(p, off)->kind;
                if (k == TOK_LPAREN) { pdepth++; }
                else if (k == TOK_RPAREN) { pdepth--; }
                else if (k == TOK_EOF) { break; }
                off++;
            } while (pdepth > 0);
            t = peek_at(p, off);
        } else {
            break;
        }
    }
    switch (t->kind) {
        case TOK_KW_VOID:
        case TOK_KW_BOOL:
        case TOK_KW_CHAR:
        case TOK_KW_SHORT:
        case TOK_KW_INT:
        case TOK_KW_LONG:
        case TOK_KW_SIGNED:
        case TOK_KW_UNSIGNED:
        case TOK_KW_FLOAT:
        case TOK_KW_DOUBLE:
        case TOK_KW_STRUCT:
        case TOK_KW_UNION:
        case TOK_KW_ENUM:
        case TOK_KW_CONST:
        case TOK_KW_VOLATILE:
        case TOK_KW_RESTRICT:
        case TOK_KW_ATOMIC:
        case TOK_KW_STATIC:
        case TOK_KW_EXTERN:
        case TOK_KW_TYPEDEF:
        case TOK_KW_AUTO:
        case TOK_KW_CONSTEXPR:
        case TOK_KW_TYPEOF:
        case TOK_KW_TYPEOF_UNQUAL:
        case TOK_KW_REGISTER:
        case TOK_KW_THREAD_LOCAL:
        case TOK_KW_INLINE:
        case TOK_KW_NORETURN:
        case TOK_KW_ALIGNAS:
            return true;
        case TOK_IDENT:
            if (is_nullability_qual_tok(t, NULL) ||
                (p->safec_mode && tok_is_ident_str(t, "_Owned"))) {
                return true;
            }
            if (t->text.ptr != NULL && t->text.ptr[0] == '_' &&
                (tok_is_ident_str(t, "__builtin_va_list") ||
                 tok_is_ident_str(t, "__typeof__") ||
                 tok_is_ident_str(t, "__typeof") ||
                 tok_is_ident_str(t, "__uint128_t") ||
                 tok_is_ident_str(t, "__int128_t") ||
                 tok_is_ident_str(t, "__int128") ||
                 tok_is_ident_str(t, "_Float16") ||
                 tok_is_ident_str(t, "__fp16") ||
                 tok_is_ident_str(t, "__thread") ||
                 tok_is_ident_str(t, "__declspec") ||
                 tok_is_ident_str(t, "__cdecl") ||
                 tok_is_ident_str(t, "__stdcall") ||
                 tok_is_ident_str(t, "__fastcall") ||
                 tok_is_ident_str(t, "__thiscall") ||
                 tok_is_ident_str(t, "__unaligned") ||
                 tok_is_ident_str(t, "__forceinline") ||
                 tok_is_ident_str(t, "__int8") ||
                 tok_is_ident_str(t, "__int16") ||
                 tok_is_ident_str(t, "__int32") ||
                 tok_is_ident_str(t, "__int64") ||
                 tok_is_ident_str(t, "__restrict") ||
                 tok_is_ident_str(t, "__restrict__") ||
                 tok_is_ident_str(t, "__const") ||
                 tok_is_ident_str(t, "__const__") ||
                 tok_is_ident_str(t, "__volatile") ||
                 tok_is_ident_str(t, "__volatile__") ||
                 tok_is_ident_str(t, "__signed") ||
                 tok_is_ident_str(t, "__signed__") ||
                 tok_is_ident_str(t, "__inline") ||
                 tok_is_ident_str(t, "__inline__"))) {
                return true;
            }
            return lookup_typedef(p, t->text) != NULL;
        default:
            return false;
    }
}

bool is_typename_start(const Parser *p, const ZeusToken *t) {
    if (t == peek(p)) {
        return is_typename_start_at(p, 0u);
    }
    if (t == peek_at(p, 1u)) {
        return is_typename_start_at(p, 1u);
    }
    switch (t->kind) {
        case TOK_KW_VOID: case TOK_KW_BOOL: case TOK_KW_CHAR: case TOK_KW_SHORT:
        case TOK_KW_INT: case TOK_KW_LONG: case TOK_KW_SIGNED: case TOK_KW_UNSIGNED:
        case TOK_KW_FLOAT: case TOK_KW_DOUBLE: case TOK_KW_STRUCT: case TOK_KW_UNION:
        case TOK_KW_ENUM: case TOK_KW_CONST: case TOK_KW_VOLATILE: case TOK_KW_RESTRICT:
        case TOK_KW_ATOMIC: case TOK_KW_STATIC: case TOK_KW_EXTERN: case TOK_KW_TYPEDEF:
        case TOK_KW_AUTO: case TOK_KW_CONSTEXPR: case TOK_KW_TYPEOF: case TOK_KW_TYPEOF_UNQUAL:
        case TOK_KW_REGISTER: case TOK_KW_THREAD_LOCAL:
        case TOK_KW_INLINE: case TOK_KW_NORETURN: case TOK_KW_ALIGNAS:
            return true;
        case TOK_IDENT:
            if (is_nullability_qual_tok(t, NULL) ||
                (p->safec_mode && tok_is_ident_str(t, "_Owned"))) {
                return true;
            }
            return lookup_typedef(p, t->text) != NULL;
        default:
            return false;
    }
}


static bool parse_const_int_expr_ex(Parser *p, bool fold_const_vars, int64_t *out_val) {
    ZeusSourceLoc loc = tok_loc(p, peek(p));
    ZeusExpr *e = parse_ternary(p);
    if (!zeus_eval_const_int_ex(e, p->diags, fold_const_vars, out_val)) {
        parse_error(p, loc, "expression is not an integer constant expression");
        *out_val = 0;
        return false;
    }
    return true;
}

bool parse_const_int_expr(Parser *p, int64_t *out_val) {
    return parse_const_int_expr_ex(p, false, out_val);
}

void parse_static_assert(Parser *p) {
    ZeusSourceLoc loc = tok_loc(p, peek(p));
    (void)expect(p, TOK_KW_STATIC_ASSERT, "'_Static_assert'");
    (void)expect(p, TOK_LPAREN, "'('");
    int64_t val = 0;
    bool ok = parse_const_int_expr(p, &val);
    const char *msg = "static assertion failed";
    if (p->c23_mode && peek(p)->kind == TOK_RPAREN) {
        /* C23 6.7.10: single-argument static_assert(expr); */
    } else {
        (void)expect(p, TOK_COMMA, "','");
        if (peek(p)->kind == TOK_STR_LIT) {
            msg = advance(p)->text.ptr;
        } else {
            parse_error(p, tok_loc(p, peek(p)), "expected string literal in _Static_assert");
        }
    }
    (void)expect(p, TOK_RPAREN, "')'");
    (void)expect(p, TOK_SEMI, "';'");
    if (ok && val == 0) {
        zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, loc, "static assertion failed: %s", msg);
        p->had_error = true;
    }
}

void apply_pragma_pack(Parser *p) {
    const ZeusToken *t = advance(p);
    uint8_t mode = t->int_suffix; /* 0 = set, 1 = push, 2 = pop */
    uint32_t val = (uint32_t)t->int_val;
    bool valid_pack = (val == 0u || val == 1u || val == 2u || val == 4u || val == 8u || val == 16u);
    if (mode != 2u && !valid_pack) {
        zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, tok_loc(p, t),
                       "invalid #pragma pack alignment %u (expected 1, 2, 4, 8, or 16)", val);
        p->had_error = true;
        if (mode == 1u && p->pack_sp < ZEUS_ARRAY_LEN(p->pack_stack)) {
            p->pack_stack[p->pack_sp++] = p->cur_pack;
        }
        return;
    }
    if (mode == 1u) {
        if (p->pack_sp < ZEUS_ARRAY_LEN(p->pack_stack)) {
            p->pack_stack[p->pack_sp++] = p->cur_pack;
        }
        if (val > 0u) {
            p->cur_pack = val;
        }
    } else if (mode == 2u) {
        if (p->pack_sp > 0u) {
            p->cur_pack = p->pack_stack[--p->pack_sp];
        } else {
            p->cur_pack = 0u;
        }
    } else {
        p->cur_pack = val;
    }
}

void apply_pragma_vis(Parser *p) {
    const ZeusToken *t = advance(p);
    uint8_t mode = t->int_suffix; /* 1 = push(int_val), 2 = pop */
    if (mode == 1u) {
        if (p->vis_sp < ZEUS_ARRAY_LEN(p->vis_stack)) {
            p->vis_stack[p->vis_sp++] = p->cur_vis;
        }
        p->cur_vis = (uint8_t)(t->int_val & 3u);
    } else if (mode == 2u) {
        if (p->vis_sp > 0u) {
            p->cur_vis = p->vis_stack[--p->vis_sp];
        } else {
            p->cur_vis = 0u;
        }
    }
}

/* ---------- Struct / Union / Enum Parsing & Layout ---------- */

static void layout_struct_or_union(Parser *p, ZeusType *ty, ZeusSourceLoc loc) {
    bool is_union = (ty->kind == TY_UNION);
    uint64_t cur_bit = 0u;
    uint64_t min_end_bytes = 0u;
    uint32_t max_align = 1u;
    bool ms_bf = (p->target->abi == ZEUS_ABI_ARM64_WIN64 || p->target->abi == ZEUS_ABI_X86_64_WIN64);
    uint64_t ms_bf_unit_bytes = 0u;
    uint64_t ms_bf_unit_off = 0u;
    uint32_t ms_bf_bits_used = 0u;

    for (ZeusField *f = ty->fields; f != NULL; f = f->next) {
        (void)refresh_tag_type(f->type);
        uint32_t nat_align = f->type->align > 0u ? f->type->align : 1u;
        uint32_t f_align = nat_align;
        bool field_attr_packed = (ty->is_packed || f->is_packed);
        bool is_packed = false;
        if (f->explicit_align > 0u) {
            f_align = field_attr_packed ? f->explicit_align
                                        : (f->explicit_align > nat_align ? f->explicit_align : nat_align);
            is_packed = (field_attr_packed && f_align < nat_align);
        } else if (field_attr_packed) {
            f_align = 1u;
            is_packed = true;
        } else if (p->cur_pack > 0u && p->cur_pack < nat_align) {
            f_align = p->cur_pack;
            is_packed = true;
        }
        uint64_t f_size = f->type->size;

        if (is_union) {
            f->offset = 0u;
            if (f->is_bitfield) {
                f->bit_offset = 0u;
                if (is_packed && f->bit_width > 0u) {
                    f->is_packed_bf = true;
                }
            }
            if ((!f->is_bitfield || f->name.ptr != NULL) && f_align > max_align) {
                max_align = f_align;
            }
            uint64_t u_size = (f->is_bitfield && is_packed && f->bit_width > 0u)
                                  ? (((uint64_t)f->bit_width + 7u) / 8u)
                                  : f_size;
            if (u_size > min_end_bytes) { min_end_bytes = u_size; }
            continue;
        }

        if (f->is_bitfield && ms_bf) {
            /* Windows MSVC / MinGW MS-struct bitfield layout:
             * - Adjacent bitfields share a storage unit iff their base type sizes match.
             * - A :0 bitfield closes an open bitfield unit and is otherwise ignored.
             * - Every non-zero bitfield (named or unnamed) contributes alignment. */
            if (f->bit_width == 0u) {
                if (ms_bf_unit_bytes != 0u) {
                    ms_bf_unit_bytes = 0u;
                    ms_bf_bits_used = 0u;
                }
                continue;
            }
            if (f_align > max_align) { max_align = f_align; }
            if (ms_bf_unit_bytes == f_size &&
                (uint64_t)ms_bf_bits_used + (uint64_t)f->bit_width <= f_size * 8u) {
                f->offset = ms_bf_unit_off;
                f->bit_offset = ms_bf_bits_used;
                ms_bf_bits_used += f->bit_width;
            } else {
                if (!zeus_align_up_u64(cur_bit, (uint64_t)f_align * 8u, &cur_bit)) {
                    parse_error(p, loc, "struct layout offset overflow");
                    return;
                }
                ms_bf_unit_off = cur_bit / 8u;
                ms_bf_unit_bytes = f_size;
                ms_bf_bits_used = f->bit_width;
                f->offset = ms_bf_unit_off;
                f->bit_offset = 0u;
                uint64_t unit_bits = 0u;
                if (!zeus_mul_u64(f_size, 8u, &unit_bits) ||
                    !zeus_add_u64(cur_bit, unit_bits, &cur_bit)) {
                    parse_error(p, loc, "struct size overflow");
                    return;
                }
            }
            continue;
        }

        if (f->is_bitfield) {
            uint64_t storage_bits = f_size * 8u;
            /* Standard Linux AAPCS64 (§8.1.7.1): unnamed and zero-width bitfields contribute
             * container alignment to the enclosing struct; Darwin ARM64 / SysV x86_64 do not. */
            bool bf_affects_align = (f->name.ptr != NULL) ||
                                    (p->target->abi == ZEUS_ABI_ARM64_LINUX);
            if (f->bit_width == 0u) {
                if (bf_affects_align && f_align > max_align) {
                    max_align = f_align;
                }
                if (!zeus_align_up_u64(cur_bit, (uint64_t)f_align * 8u, &cur_bit)) {
                    parse_error(p, loc, "struct layout offset overflow");
                    return;
                }
                continue;
            }
            if (bf_affects_align && f_align > max_align) {
                max_align = f_align;
            }
            if (!is_packed && storage_bits > 0u) {
                uint64_t container = (cur_bit / storage_bits) * storage_bits;
                if ((cur_bit - container) + (uint64_t)f->bit_width > storage_bits) {
                    if (!zeus_add_u64(container, storage_bits, &cur_bit)) {
                        parse_error(p, loc, "struct layout offset overflow");
                        return;
                    }
                    container = cur_bit;
                }
                f->offset = container / 8u;
                f->bit_offset = (uint32_t)(cur_bit - container);
                if (!zeus_add_u64(cur_bit, (uint64_t)f->bit_width, &cur_bit)) {
                    parse_error(p, loc, "struct size overflow");
                    return;
                }
            } else {
                /* Packed bitfield (__attribute__((packed)) or #pragma pack(1)): pack tightly
                 * at bit granularity without forcing natural storage-unit alignment or tail
                 * padding past the occupied bytes. */
                if (f_align > 1u && storage_bits > 0u) {
                    uint64_t unit_bits = (uint64_t)f_align * 8u;
                    uint64_t container = (cur_bit / storage_bits) * storage_bits;
                    if ((cur_bit - container) + (uint64_t)f->bit_width > storage_bits) {
                        if (!zeus_align_up_u64(cur_bit, unit_bits, &cur_bit)) {
                            parse_error(p, loc, "struct layout offset overflow");
                            return;
                        }
                    }
                }
                f->offset = cur_bit / 8u;
                f->bit_offset = (uint32_t)(cur_bit % 8u);
                f->is_packed_bf = true;
                if (!zeus_add_u64(cur_bit, (uint64_t)f->bit_width, &cur_bit)) {
                    parse_error(p, loc, "struct size overflow");
                    return;
                }
            }
        } else {
            ms_bf_unit_bytes = 0u;
            ms_bf_bits_used = 0u;
            if (f_align > max_align) { max_align = f_align; }
            if (!zeus_align_up_u64(cur_bit, (uint64_t)f_align * 8u, &cur_bit)) {
                parse_error(p, loc, "struct layout offset overflow");
                return;
            }
            f->offset = cur_bit / 8u;
            uint64_t f_bits = 0u;
            if (!zeus_mul_u64(f_size, 8u, &f_bits) || !zeus_add_u64(cur_bit, f_bits, &cur_bit)) {
                parse_error(p, loc, "struct size overflow");
                return;
            }
        }
    }

    uint64_t cur_bytes = is_union ? min_end_bytes
                                  : ((cur_bit / 8u) + ((cur_bit % 8u) != 0u ? 1u : 0u));
    if (min_end_bytes > cur_bytes) {
        cur_bytes = min_end_bytes;
    }
    uint64_t total_size = 0u;
    if (!zeus_align_up_u64(cur_bytes, max_align, &total_size)) {
        parse_error(p, loc, "struct total size overflow");
        return;
    }
    ty->size = total_size;
    ty->align = max_align;
    ty->is_complete = true;
    ty->is_incomplete = false;
}

static void parse_struct_alignas_and_attrs(Parser *p, ParsedAttrs *a) {
    for (;;) {
        size_t before = p->pos;
        parse_attributes_ext(p, a);
        if (peek(p)->kind == TOK_KW_ALIGNAS) {
            const ZeusToken *t = advance(p);
            (void)expect(p, TOK_LPAREN, "'('");
            uint32_t al = 1u;
            if (is_typename_start(p, peek(p))) {
                ZeusType *at = parse_type_name(p);
                al = at->align;
            } else {
                int64_t av = 0;
                (void)parse_const_int_expr(p, &av);
                if (av == 0) {
                    al = 0u;
                } else if (av < 0 || !zeus_is_pow2_u64((uint64_t)av)) {
                    parse_error(p, tok_loc(p, t), "_Alignas requires a zero or positive power-of-two alignment");
                } else if ((uint64_t)av > (UINT64_C(1) << 28)) {
                    parse_error(p, tok_loc(p, t), "_Alignas alignment exceeds maximum supported alignment");
                } else {
                    al = (uint32_t)av;
                }
            }
            (void)expect(p, TOK_RPAREN, "')'");
            if (al > a->align) { a->align = al; }
        }
        if (p->pos == before) { break; }
    }
}

static ZeusType *parse_struct_or_union(Parser *p, bool is_union) {
    const ZeusToken *kw_tok = advance(p); /* struct or union */
    ZeusSourceLoc loc = tok_loc(p, kw_tok);
    uint8_t st_origin = cur_token_origin(p, kw_tok);
    ParsedAttrs pre_a;
    init_parsed_attrs(p, &pre_a);
    parse_struct_alignas_and_attrs(p, &pre_a);

    ZeusTypeKind kind = is_union ? TY_UNION : TY_STRUCT;
    ZeusStr tag = {NULL, 0u, 0u};
    if (peek(p)->kind == TOK_IDENT) {
        tag = advance(p)->text;
    }
    if (peek(p)->kind == TOK_KW_ALIGNAS) {
        parse_struct_alignas_and_attrs(p, &pre_a);
    }

    bool has_body = (peek(p)->kind == TOK_LBRACE);
    bool is_fwd = (!has_body && peek(p)->kind == TOK_SEMI);
    ZeusType *ty = NULL;

    if (tag.ptr != NULL) {
        ty = (has_body || is_fwd) ? lookup_tag_cur_scope(p, tag) : lookup_tag(p, tag);
        if (ty != NULL && ty->kind != kind) {
            zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, loc,
                           "tag '%s' declared with wrong kind", tag.ptr);
            p->had_error = true;
            ty = NULL;
        }
    }

    if (ty == NULL) {
        ty = ZEUS_ARENA_NEW(p->arena, ZeusType);
        ty->kind = kind;
        ty->tag = tag;
        ty->align = 1u;
        ty->canon = ty;
        ty->is_incomplete = true;
        ty->origin_flags = st_origin;
        if (tag.ptr != NULL) {
            define_tag(p, tag, ty);
        }
    }
    if (pre_a.is_packed) {
        ty->is_packed = true;
    }
    if (is_union && pre_a.is_transparent_union) {
        ty->is_transparent_union = true;
    }
    if (p->safec_mode && pre_a.sc.has_any) {
        safec_apply_attrs_to_type(p, ty, &pre_a.sc);
    }

    if (!has_body) {
        return ty;
    }

    bool is_types_restatement = (ty->is_complete && p->safec_mode &&
                                 (st_origin & ZEUS_FILE_TYPES) != 0u);
    if (ty->is_complete && !is_types_restatement) {
        zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, loc,
                       "redefinition of %s '%s'",
                       is_union ? "union" : "struct",
                       tag.ptr != NULL ? tag.ptr : "<anonymous>");
        p->had_error = true;
    }

    if (p->record_type_decls && tag.ptr != NULL && p->cur_scope == p->global_scope) {
        ZeusTypeDecl *td = ZEUS_ARENA_NEW(p->decl_arena, ZeusTypeDecl);
        if (td != NULL) {
            td->name = tag;
            td->type = ty;
            td->loc = loc;
            td->is_typedef = false;
            if (p->type_decl_tail == NULL) { p->type_decl_head = td; p->type_decl_tail = td; }
            else { p->type_decl_tail->next = td; p->type_decl_tail = td; }
        }
    }
    if (!enter_depth(p)) {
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
        return ty;
    }

    (void)expect(p, TOK_LBRACE, "'{'");
    p->struct_depth++;
    ZeusField *head = NULL;
    ZeusField *tail = NULL;
    uint32_t field_count = 0u;

    while (peek(p)->kind != TOK_RBRACE && peek(p)->kind != TOK_EOF) {
        if (peek(p)->kind == TOK_PRAGMA_PACK) {
            apply_pragma_pack(p);
            continue;
        }
        if (peek(p)->kind == TOK_PRAGMA_SAFEC) {
            apply_pragma_safec(p);
            continue;
        }
        if (peek(p)->kind == TOK_KW_STATIC_ASSERT) {
            parse_static_assert(p);
            continue;
        }
        if (match(p, TOK_SEMI)) {
            continue;
        }
        DeclSpec ds;
        if (!parse_decl_spec(p, &ds)) {
            while (peek(p)->kind != TOK_SEMI && peek(p)->kind != TOK_RBRACE &&
                   peek(p)->kind != TOK_EOF) {
                (void)advance(p);
            }
            (void)match(p, TOK_SEMI);
            continue;
        }

        /* C11 6.7.2.1p13 anonymous struct/union member: `struct { int a; };`
         * Only unnamed, complete struct/union types become anonymous members;
         * tagged declarations (`struct S;`) never form cycles or DAG blowups. */
        if (match(p, TOK_SEMI)) {
            if ((ds.type->kind == TY_STRUCT || ds.type->kind == TY_UNION) &&
                ds.type->tag.ptr == NULL && ds.type->is_complete && ds.type != ty) {
                ZeusField *f = ZEUS_ARENA_NEW(p->arena, ZeusField);
                f->type = ds.type;
                f->is_packed = ds.is_packed;
                if (ds.alignas_val > 0u) {
                    f->explicit_align = ds.alignas_val;
                    if (ds.alignas_val > f->type->align) {
                        f->type = clone_type(p->arena, f->type);
                        f->type->align = ds.alignas_val;
                    }
                }
                if (p->safec_mode && ds.sc.has_any) {
                    safec_apply_attrs_to_decl(p, &f->safec, &ds.sc, loc, st_origin);
                }
                if (head == NULL) { head = f; tail = f; }
                else { tail->next = f; tail = f; }
                field_count++;
            }
            continue;
        }

        for (;;) {
            ZeusSourceLoc floc = tok_loc(p, peek(p));
            ZeusStr fname = {NULL, 0u, 0u};
            if (ds.is_auto && p->c23_mode && (ds.type == p->ty_auto || ds.type->canon == p->ty_auto)) {
                parse_error(p, floc, "'auto' is not allowed in struct or union member declarations");
                ds.type = p->ty_int;
            }
            ZeusType *fty = ds.type;
            if (peek(p)->kind != TOK_COLON) {
                fty = parse_declarator(p, ds.type, &fname, NULL, NULL, true);
            }
            if (ds.has_alignas && ds.alignas_explicit > 0u && ds.alignas_explicit < fty->align) {
                parse_error(p, tok_loc(p, peek(p)), "_Alignas alignment is less than minimum alignment");
            }
            if (ds.alignas_val > fty->align) {
                fty = clone_type(p->arena, fty);
                fty->align = ds.alignas_val;
            }
            /* Reject incomplete / self-referential struct/union fields (preserving C11 FAMs) */
            {
                const ZeusType *chk = (fty->kind == TY_ARRAY && fty->is_incomplete) ? fty->base : fty;
                while (chk != NULL && chk->kind == TY_ARRAY) { chk = chk->base; }
                if (chk == NULL || chk->kind == TY_VOID ||
                    ((chk->kind == TY_STRUCT || chk->kind == TY_UNION) &&
                     (!chk->is_complete || chk == ty))) {
                    parse_error(p, floc, "field has incomplete type");
                    fty = p->ty_int;
                } else if (chk->kind == TY_FUNC) {
                    parse_error(p, floc, "field declared as a function");
                    fty = p->ty_int;
                }
            }

            ZeusField *f = ZEUS_ARENA_NEW(p->arena, ZeusField);
            f->name = fname;
            f->type = fty;
            f->loc = floc;
            f->is_packed = ds.is_packed;
            f->explicit_align = ds.alignas_val;

            if (fname.ptr != NULL) {
                for (const ZeusField *dup = head; dup != NULL; dup = dup->next) {
                    if (dup->name.ptr == fname.ptr) {
                        zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, tok_loc(p, peek(p)),
                                       "duplicate member '%s'", fname.ptr);
                        p->had_error = true;
                        break;
                    }
                }
            }

            if (match(p, TOK_COLON)) {
                if (ds.has_alignas) {
                    parse_error(p, tok_loc(p, peek(p)), "_Alignas cannot be applied to a bit-field");
                }
                int64_t width = 0;
                (void)parse_const_int_expr(p, &width);
                uint64_t max_bits = (fty->kind == TY_BOOL) ? 1u : fty->size * 8u;
                if (!zeus_type_is_integer(fty)) {
                    parse_error(p, tok_loc(p, peek(p)), "bit-field has non-integer type");
                    width = 1;
                } else if (width == 0 && fname.ptr != NULL) {
                    parse_error(p, tok_loc(p, peek(p)), "named bit-field cannot have zero width");
                    width = 1;
                } else if (width < 0 || (uint64_t)width > max_bits) {
                    parse_error(p, tok_loc(p, peek(p)), "invalid bitfield width");
                    width = 1;
                }
                f->is_bitfield = true;
                f->bit_width = (uint32_t)width;
            }
            ParsedAttrs fattrs;
            init_parsed_attrs(p, &fattrs);
            if (p->safec_mode && ds.sc.has_any) {
                fattrs.sc = ds.sc;
            }
            for (;;) {
                bool got = parse_safec_bounds_quals(p, p->safec_mode ? &fattrs.sc : NULL);
                size_t before = p->pos;
                parse_attributes_ext(p, &fattrs);
                if (!got && p->pos == before) { break; }
            }
            if (fattrs.vec_attr_kind != 0u) {
                f->type = make_vector_type(p, f->type, fattrs.vec_attr_kind,
                                           fattrs.vec_attr_val, fattrs.vec_attr_loc);
            }
            if (fattrs.is_packed) {
                f->is_packed = true;
            }
            if (fattrs.align > f->explicit_align) {
                f->explicit_align = fattrs.align;
                if (fattrs.align > f->type->align) {
                    f->type = clone_type(p->arena, f->type);
                    f->type->align = fattrs.align;
                }
            }
            if (p->safec_mode && fattrs.sc.has_any) {
                if (fattrs.sc.bounds_kind != SC_BND_DEFAULT ||
                    fattrs.sc.ptr_kind != SC_PTR_DEFAULT ||
                    fattrs.sc.nullability != SC_NULL_UNSPEC ||
                    fattrs.sc.is_send || fattrs.sc.is_zeroed ||
                    fattrs.sc.is_until_next_call || fattrs.sc.is_noescape ||
                    fattrs.sc.is_null_terminated) {
                    f->type = clone_type(p->arena, f->type);
                    (void)safec_clone_type_meta(p->arena, f->type);
                    safec_apply_attrs_to_type(p, f->type, &fattrs.sc);
                }
                safec_apply_attrs_to_decl(p, &f->safec, &fattrs.sc, floc, st_origin);
                if (p->safec_mode &&
                    (st_origin & (ZEUS_FILE_SYSTEM | ZEUS_FILE_LEGACY)) == 0u &&
                    !fattrs.sc.is_unsafe && !pre_a.sc.is_unsafe &&
                    (fattrs.sc.acquired_before_locks != NULL ||
                     fattrs.sc.acquired_after_locks != NULL)) {
                    zeus_diag_emit(p->diags, ZEUS_DIAG_ERROR, floc,
                                   "[SC0053] the order of locks is declared only between global locks, by name");
                    p->had_error = true;
                }
            }

            if (head == NULL) { head = f; tail = f; }
            else { tail->next = f; tail = f; }
            field_count++;
            /* If an anonymous nested struct/union is given a member name (not an
             * anonymous flattened member), its deferred bounds refs cannot refer to
             * the enclosing struct's fields — force resolution now. */
            if (p->safec_mode && fname.ptr != NULL && f->type != NULL &&
                (f->type->kind == TY_STRUCT || f->type->kind == TY_UNION) &&
                f->type->tag.ptr == NULL && f->type->is_complete) {
                safec_resolve_struct_forward_refs(p, f->type, false);
            }

            if (!match(p, TOK_COMMA)) {
                break;
            }
        }
        (void)expect(p, TOK_SEMI, "';'");
    }
    (void)expect(p, TOK_RBRACE, "'}'");

    ParsedAttrs post_a;
    init_parsed_attrs(p, &post_a);
    parse_struct_alignas_and_attrs(p, &post_a);

    if (is_types_restatement) {
        /* Merge Safe C annotations from #pragma clang safe_c types restatement */
        ZeusField *orig = ty->fields;
        ZeusField *rest = head;
        bool match_ok = (field_count == ty->field_count);
        while (match_ok && orig != NULL && rest != NULL) {
            if (orig->name.ptr != rest->name.ptr) {
                match_ok = false;
                break;
            }
            if (orig->type != NULL && rest->type != NULL &&
                orig->type->kind != rest->type->kind) {
                match_ok = false;
                break;
            }
            if (rest->type != NULL && rest->type->safec != NULL) {
                orig->type = clone_type(p->arena, orig->type);
                ZeusSafeCTypeMeta *nm = safec_clone_type_meta(p->arena, orig->type);
                *nm = *rest->type->safec;
            } else if (rest->type != NULL && rest->type->kind == TY_PTR &&
                       orig->type != NULL && orig->type->safec != NULL &&
                       orig->type->safec->nullability == SC_NULL_NULLABLE) {
                /* #pragma clang safe_c types restatement defaults unannotated ptrs to _Nonnull */
                orig->type = clone_type(p->arena, orig->type);
                ZeusSafeCTypeMeta *nm = safec_clone_type_meta(p->arena, orig->type);
                nm->nullability = SC_NULL_UNSPEC;
            }
            if (rest->safec != NULL) {
                orig->safec = rest->safec;
            }
            orig = orig->next;
            rest = rest->next;
        }
        if (!match_ok) {
            zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, loc,
                           "[SC0092] types-file restatement of %s '%s' does not match original layout",
                           is_union ? "union" : "struct",
                           tag.ptr != NULL ? tag.ptr : "<anonymous>");
            p->had_error = true;
        } else {
            ZeusSafeCTypeMeta *tm = safec_ensure_type_meta(p->arena, ty);
            tm->is_restated_types = true;
            if (post_a.sc.has_any) { safec_apply_attrs_to_type(p, ty, &post_a.sc); }
            safec_resolve_struct_forward_refs(p, ty, false);
        }
        if (p->struct_depth > 0u) { p->struct_depth--; }
        leave_depth(p);
        return ty;
    }

    /* C11 6.7.2.1p3: validate no incomplete members (except trailing flexible array member
     * in a struct with at least one prior named member) */
    uint32_t named_prior = 0u;
    for (const ZeusField *f = head; f != NULL; f = f->next) {
        if (f->type->kind == TY_VOID || f->type->is_incomplete) {
            bool is_valid_fam = (!is_union && f->next == NULL && named_prior > 0u &&
                                 f->type->kind == TY_ARRAY && f->type->is_incomplete &&
                                 f->type->base != NULL && f->type->base->kind != TY_VOID &&
                                 !f->type->base->is_incomplete);
            if (!is_valid_fam) {
                parse_error(p, loc, "field has incomplete type or invalid flexible array member");
            }
        }
        if (f->name.ptr != NULL || f->type->kind == TY_STRUCT || f->type->kind == TY_UNION) {
            named_prior++;
        }
    }

    ty->fields = head;
    ty->field_count = field_count;
    ty->origin_flags = st_origin;
    /* ZEUS-034: Unannotated pointer fields in system / #pragma clang safe_c legacy structs
     * (e.g. <netdb.h> struct addrinfo::ai_next, <ifaddrs.h>) may legitimately hold NULL;
     * default them to _Nullable so reading them into _Nullable does not emit a spurious
     * non-null runtime trap and assigning NULL is allowed. */
    if (p->safec_mode &&
        (st_origin & (ZEUS_FILE_SYSTEM | ZEUS_FILE_LEGACY)) != 0u &&
        (st_origin & (ZEUS_FILE_TYPES | ZEUS_FILE_BUILTIN_SAFEC)) == 0u) {
        for (ZeusField *f = head; f != NULL; f = f->next) {
            if (f->type != NULL && f->type->kind == TY_PTR &&
                (f->type->safec == NULL || f->type->safec->nullability == SC_NULL_UNSPEC)) {
                f->type = clone_type(p->arena, f->type);
                ZeusSafeCTypeMeta *fm = safec_clone_type_meta(p->arena, f->type);
                fm->nullability = SC_NULL_NULLABLE;
            }
        }
    }
    if (post_a.is_packed) {
        ty->is_packed = true;
    }
    if (is_union && post_a.is_transparent_union) {
        ty->is_transparent_union = true;
    }
    layout_struct_or_union(p, ty, loc);
    build_field_hash(p->arena, ty);
    uint32_t st_align = post_a.align > pre_a.align ? post_a.align : pre_a.align;
    if (st_align > ty->align) {
        ty->align = st_align;
        uint64_t rounded = ty->size;
        if (zeus_align_up_u64(ty->size, ty->align, &rounded)) {
            ty->size = rounded;
        }
    }
    if (p->safec_mode && post_a.sc.has_any) {
        safec_apply_attrs_to_type(p, ty, &post_a.sc);
    }
    if (p->struct_depth > 0u) { p->struct_depth--; }
    if (p->safec_mode) {
        bool defer = (ty->tag.ptr == NULL && p->struct_depth > 0u);
        safec_resolve_struct_forward_refs(p, ty, defer);
    }
    leave_depth(p);
    return ty;
}

bool int_fits_type(int64_t val, bool val_is_unsigned, const ZeusType *ty) {
    if (ty == NULL || !zeus_type_is_integer(ty)) { return true; }
    if (ty->kind == TY_BOOL) {
        return (!val_is_unsigned && (val == 0 || val == 1)) ||
               (val_is_unsigned && ((uint64_t)val <= 1u));
    }
    uint64_t bits = ty->size * 8u;
    if (bits >= 64u) {
        if (ty->is_unsigned) { return val_is_unsigned || val >= 0; }
        if (val_is_unsigned) { return (uint64_t)val <= (uint64_t)INT64_MAX; }
        return true;
    }
    if (ty->is_unsigned) {
        uint64_t umax = (UINT64_C(1) << bits) - 1u;
        if (!val_is_unsigned && val < 0) { return false; }
        return (uint64_t)val <= umax;
    }
    int64_t smax = (int64_t)((UINT64_C(1) << (bits - 1u)) - 1u);
    int64_t smin = -smax - 1;
    if (val_is_unsigned) { return (uint64_t)val <= (uint64_t)smax; }
    return val >= smin && val <= smax;
}

static ZeusType *parse_enum_spec(Parser *p) {
    ZeusSourceLoc loc = tok_loc(p, advance(p)); /* enum */
    skip_attributes(p);
    ZeusStr tag = {NULL, 0u, 0u};
    if (peek(p)->kind == TOK_IDENT &&
        !tok_is_ident_str(peek(p), "__enum_options") &&
        !tok_is_ident_str(peek(p), "__enum_closed") &&
        !tok_is_ident_str(peek(p), "__enum_open")) {
        tag = advance(p)->text;
    } else if (peek(p)->kind == TOK_IDENT &&
               (peek_at(p, 1u)->kind == TOK_COLON || peek_at(p, 1u)->kind == TOK_LBRACE)) {
        /* macOS SDK enum attribute macro before ':' or '{' */
        if (tok_is_ident_str(peek(p), "__enum_options") ||
            tok_is_ident_str(peek(p), "__enum_closed") ||
            tok_is_ident_str(peek(p), "__enum_open")) {
            (void)advance(p);
        } else {
            tag = advance(p)->text;
        }
    }
    skip_attributes(p);

    ZeusType *under_ty = NULL;
    if (match(p, TOK_COLON)) {
        ZeusSourceLoc uloc = tok_loc(p, peek(p));
        under_ty = parse_type_name(p);
        if (under_ty != NULL && (!zeus_type_is_integer(under_ty) || under_ty->kind == TY_BOOL)) {
            parse_error(p, uloc, "enum underlying type must be an integer type");
            under_ty = p->ty_int;
        }
    }

    bool is_enum_def = (peek(p)->kind == TOK_LBRACE);
    ZeusType *ty = NULL;
    if (tag.ptr != NULL) {
        ty = is_enum_def ? lookup_tag_cur_scope(p, tag) : lookup_tag(p, tag);
    }
    if (ty == NULL) {
        ty = ZEUS_ARENA_NEW(p->arena, ZeusType);
        ty->kind = TY_ENUM;
        ty->tag = tag;
        ty->canon = ty;
        ty->base = under_ty;
        ty->size = under_ty != NULL && under_ty->size > 0u ? under_ty->size : 4u;
        ty->align = under_ty != NULL && under_ty->align > 0u ? under_ty->align : 4u;
        ty->is_unsigned = under_ty != NULL ? under_ty->is_unsigned : false;
        ty->is_complete = true;
        if (tag.ptr != NULL) {
            define_tag(p, tag, ty);
        }
    } else if (under_ty != NULL) {
        if (ty->base != NULL) {
            if (!zeus_types_compatible(ty->base, under_ty)) {
                parse_error(p, loc, "redeclaration of enum with different underlying type");
            }
        } else {
            if (is_enum_def || ty->is_complete) {
                parse_error(p, loc, "enum previously declared without fixed underlying type");
            }
            ty->base = under_ty;
            ty->size = under_ty->size > 0u ? under_ty->size : 4u;
            ty->align = under_ty->align > 0u ? under_ty->align : 4u;
            ty->is_unsigned = under_ty->is_unsigned;
        }
    }

    if (!match(p, TOK_LBRACE)) {
        return ty;
    }

    /* N1570 §6.7.2.2 / WG14 DR118: enum type is incomplete until its closing '}' */
    ty->is_complete = false;
    ty->is_incomplete = true;
    uint64_t next_uval = 0u;
    bool has_neg = false;
    int64_t min_sval = 0;
    uint64_t max_uval = 0u;
    bool prev_unsigned = false;
    bool prev_was_neg = false;
    ZeusType *effective_under = ty->base;
    ZeusEnumConst *ec_tail = ty->enum_consts;
    while (ec_tail != NULL && ec_tail->next != NULL) { ec_tail = ec_tail->next; }
    while (peek(p)->kind != TOK_RBRACE && peek(p)->kind != TOK_EOF) {
        if (peek(p)->kind != TOK_IDENT) {
            parse_error(p, tok_loc(p, peek(p)), "expected enumerator identifier");
            break;
        }
        const ZeusToken *id = advance(p);
        ZeusSourceLoc id_loc = tok_loc(p, id);
        skip_attributes(p);
        bool expr_unsigned = false;
        if (match(p, TOK_ASSIGN)) {
            ZeusExpr *ce = parse_assign(p);
            int64_t cv = 0;
            if (!zeus_eval_const_int(ce, NULL, &cv)) {
                parse_error(p, id_loc, "enumerator value is not an integer constant expression");
            } else {
                next_uval = (uint64_t)cv;
                expr_unsigned = (ce != NULL && ce->type != NULL && ce->type->is_unsigned);
            }
        } else {
            expr_unsigned = (effective_under != NULL)
                                ? effective_under->is_unsigned
                                : (prev_unsigned || (!prev_was_neg && next_uval > (uint64_t)INT64_MAX));
        }
        int64_t cur_val = (int64_t)next_uval;
        bool cur_is_neg = (!expr_unsigned && cur_val < 0);
        if (cur_is_neg) {
            if (!has_neg || cur_val < min_sval) { min_sval = cur_val; }
            has_neg = true;
        } else {
            if (next_uval > max_uval) { max_uval = next_uval; }
        }
        if (effective_under != NULL && !int_fits_type(cur_val, expr_unsigned, effective_under)) {
            parse_error(p, id_loc, "enumerator value is not representable in enum underlying type");
        }
        ZeusType *const_ty = effective_under;
        if (const_ty == NULL) {
            if (cur_is_neg) {
                if (cur_val >= INT32_MIN) {
                    const_ty = p->ty_int;
                } else {
                    const_ty = (p->target->long_size == 8u) ? p->ty_long : p->ty_llong;
                }
            } else if (next_uval <= (uint64_t)INT32_MAX) {
                const_ty = p->ty_int;
            } else if (expr_unsigned && next_uval <= UINT32_MAX) {
                const_ty = p->ty_uint;
            } else if (!expr_unsigned && next_uval <= (uint64_t)INT64_MAX) {
                const_ty = (p->target->long_size == 8u) ? p->ty_long : p->ty_llong;
            } else {
                const_ty = (p->target->long_size == 8u) ? p->ty_ulong : p->ty_ullong;
            }
        }
        define_enum_const(p, id->text, cur_val, const_ty, id_loc);
        {
            ZeusEnumConst *ec = ZEUS_ARENA_NEW(p->arena, ZeusEnumConst);
            ec->name = id->text;
            ec->value = cur_val;
            ec->next = NULL;
            if (ec_tail == NULL) {
                ty->enum_consts = ec;
                ec_tail = ec;
            } else {
                ec_tail->next = ec;
                ec_tail = ec;
            }
            ty->enum_const_count++;
        }
        prev_unsigned = expr_unsigned;
        prev_was_neg = cur_is_neg;
        next_uval++;
        skip_attributes(p);
        if (!match(p, TOK_COMMA)) {
            break;
        }
    }
    if (effective_under == NULL) {
        ZeusType *chosen = NULL;
        if (!has_neg) {
            if (max_uval <= UINT32_MAX) {
                chosen = p->ty_uint;
            } else {
                chosen = (p->target->long_size == 8u) ? p->ty_ulong : p->ty_ullong;
            }
        } else {
            if (min_sval >= INT32_MIN && max_uval <= (uint64_t)INT32_MAX) {
                chosen = p->ty_int;
            } else {
                chosen = (p->target->long_size == 8u) ? p->ty_long : p->ty_llong;
            }
        }
        ty->base = chosen;
        ty->size = chosen->size;
        ty->align = chosen->align;
        ty->is_unsigned = chosen->is_unsigned;
    }
    (void)expect(p, TOK_RBRACE, "'}'");
    ty->is_incomplete = false;
    ty->is_complete = true;
    if (p->record_type_decls && tag.ptr != NULL && p->cur_scope == p->global_scope) {
        ZeusTypeDecl *td = ZEUS_ARENA_NEW(p->decl_arena, ZeusTypeDecl);
        if (td != NULL) {
            td->name = tag;
            td->type = ty;
            td->loc = loc;
            td->is_typedef = false;
            if (p->type_decl_tail == NULL) { p->type_decl_head = td; p->type_decl_tail = td; }
            else { p->type_decl_tail->next = td; p->type_decl_tail = td; }
        }
    }
    (void)loc;
    return ty;
}

bool parse_decl_spec(Parser *p, DeclSpec *out) {
    init_decl_spec(p, out);
    ZeusSourceLoc start_loc = tok_loc(p, peek(p));

    bool has_void = false, has_bool = false, has_char = false, has_short = false;
    bool has_int = false, has_signed = false, has_unsigned = false, has_int128 = false;
    bool has_float = false, has_double = false;
    int long_count = 0;
    bool is_const = false, is_volatile = false, is_restrict = false, is_atomic = false;
    bool has_nullability = false;
    uint8_t nullability = SC_NULL_UNSPEC;
    ZeusType *user_ty = NULL;
    bool any = false;

    for (;;) {
        const ZeusToken *pt_attr = peek(p);
        if ((pt_attr->kind == TOK_LBRACKET && peek_at(p, 1u)->kind == TOK_LBRACKET) ||
            (pt_attr->kind == TOK_IDENT && pt_attr->text.ptr != NULL &&
             pt_attr->text.ptr[0] == '_' && pt_attr->text.ptr[1] == '_')) {
            ParsedAttrs ds_attrs;
            init_parsed_attrs(p, &ds_attrs);
            ds_attrs.align = out->alignas_val;
            ds_attrs.is_weak = out->is_weak;
            ds_attrs.visibility = out->visibility;
            ds_attrs.is_noinline = out->is_noinline;
            ds_attrs.is_no_instrument = out->is_no_instrument;
            ds_attrs.is_gnu_inline = out->is_gnu_inline;
            ds_attrs.is_unused = out->is_unused;
            ds_attrs.is_noreturn = out->is_noreturn;
            ds_attrs.is_warn_unused = out->is_warn_unused;
            ds_attrs.is_constructor = out->is_constructor;
            ds_attrs.is_destructor = out->is_destructor;
            ds_attrs.is_packed = out->is_packed;
            ds_attrs.is_transparent_union = out->is_transparent_union;
            ds_attrs.ctor_priority = out->ctor_priority;
            ds_attrs.dtor_priority = out->dtor_priority;
            ds_attrs.wasm_export_name = out->wasm_export_name;
            ds_attrs.wasm_import_module = out->wasm_import_module;
            ds_attrs.wasm_import_name = out->wasm_import_name;
            parse_attributes_ext_slow(p, &ds_attrs);
            out->alignas_val = ds_attrs.align;
            out->is_weak = ds_attrs.is_weak;
            out->visibility = ds_attrs.visibility;
            out->is_noinline = ds_attrs.is_noinline;
            out->is_no_instrument = ds_attrs.is_no_instrument;
            out->is_gnu_inline = ds_attrs.is_gnu_inline;
            out->is_unused = ds_attrs.is_unused;
            out->is_noreturn = ds_attrs.is_noreturn;
            out->is_warn_unused = ds_attrs.is_warn_unused;
            out->is_constructor = ds_attrs.is_constructor;
            out->is_destructor = ds_attrs.is_destructor;
            out->is_packed = ds_attrs.is_packed;
            out->is_transparent_union = ds_attrs.is_transparent_union;
            out->ctor_priority = ds_attrs.ctor_priority;
            out->dtor_priority = ds_attrs.dtor_priority;
            out->wasm_export_name = ds_attrs.wasm_export_name;
            out->wasm_import_module = ds_attrs.wasm_import_module;
            out->wasm_import_name = ds_attrs.wasm_import_name;
            if (ds_attrs.vec_attr_kind != 0u) {
                out->vec_attr_kind = ds_attrs.vec_attr_kind;
                out->vec_attr_val = ds_attrs.vec_attr_val;
                out->vec_attr_loc = ds_attrs.vec_attr_loc;
            }
            if (p->safec_mode && ds_attrs.sc.has_any) {
                safec_merge_parsed_attrs(&out->sc, &ds_attrs.sc);
            }
        }
        const ZeusToken *t = peek(p);
        if (t->kind == TOK_KW_TYPEDEF) { out->is_typedef = true; any = true; (void)advance(p); continue; }
        if (t->kind == TOK_KW_STATIC) { out->is_static = true; any = true; (void)advance(p); continue; }
        if (t->kind == TOK_KW_EXTERN) { out->is_extern = true; any = true; (void)advance(p); continue; }
        if (t->kind == TOK_KW_AUTO) { out->is_auto = true; any = true; (void)advance(p); continue; }
        if (t->kind == TOK_KW_CONSTEXPR) {
            out->is_constexpr = true;
            is_const = true;
            any = true;
            (void)advance(p);
            continue;
        }
        if (t->kind == TOK_KW_REGISTER) { out->is_register = true; any = true; (void)advance(p); continue; }
        if (t->kind == TOK_KW_THREAD_LOCAL || tok_is_ident_str(t, "__thread")) {
            out->is_tls = true; any = true; (void)advance(p); continue;
        }
        if (t->kind == TOK_KW_INLINE || tok_is_ident_str(t, "__inline") ||
            tok_is_ident_str(t, "__inline__") || tok_is_ident_str(t, "__forceinline")) {
            out->is_inline = true; any = true; (void)advance(p); continue;
        }
        if (t->kind == TOK_KW_NORETURN) { out->is_noreturn = true; any = true; (void)advance(p); continue; }
        if (t->kind == TOK_KW_CONST || tok_is_ident_str(t, "__const") || tok_is_ident_str(t, "__const__")) {
            is_const = true; any = true; (void)advance(p); continue;
        }
        if (t->kind == TOK_KW_VOLATILE || tok_is_ident_str(t, "__volatile") || tok_is_ident_str(t, "__volatile__")) {
            is_volatile = true; any = true; (void)advance(p); continue;
        }
        if (t->kind == TOK_KW_RESTRICT || tok_is_ident_str(t, "__restrict") || tok_is_ident_str(t, "__restrict__")) {
            is_restrict = true; any = true; (void)advance(p); continue;
        }
        if (t->kind == TOK_IDENT && t->text.ptr != NULL && t->text.ptr[0] == '_') {
            uint8_t nq = SC_NULL_UNSPEC;
            if (is_nullability_qual_tok(t, &nq)) {
                has_nullability = true;
                nullability = nq;
                any = true;
                (void)advance(p);
                continue;
            }
            ParsedSafeCAttrs sc_tmp;
            memset(&sc_tmp, 0, sizeof(sc_tmp));
            if (parse_safec_bounds_quals(p, p->safec_mode ? &sc_tmp : NULL)) {
                if (p->safec_mode) {
                    safec_merge_parsed_attrs(&out->sc, &sc_tmp);
                }
                any = true;
                continue;
            }
        }
        if (t->kind == TOK_KW_ATOMIC) {
            ZeusSourceLoc aloc = tok_loc(p, t);
            any = true;
            if (peek_at(p, 1u)->kind == TOK_LPAREN) {
                /* C11 §6.7.2.4: _Atomic(type-name) atomic type specifier */
                (void)advance(p);
                (void)advance(p);
                ZeusType *inner = parse_type_name(p);
                (void)expect(p, TOK_RPAREN, "')'");
                if (inner->kind == TY_ARRAY || inner->kind == TY_FUNC) {
                    parse_error(p, aloc, "_Atomic(type-name) cannot specify an array or function type");
                } else if (inner->is_atomic || inner->is_const || inner->is_volatile || inner->is_restrict) {
                    parse_error(p, aloc, "_Atomic(type-name) cannot specify an atomic or qualified type");
                }
                ZeusType *aty = clone_type(p->arena, inner);
                aty->is_atomic = true;
                if ((aty->size == 1u || aty->size == 2u || aty->size == 4u || aty->size == 8u ||
                     (aty->size == 16u && p->target->ptr_size == 8u)) &&
                    aty->align < (uint32_t)aty->size) {
                    aty->align = (uint32_t)aty->size;
                }
                user_ty = aty;
            } else {
                /* C11 §6.7.3: _Atomic type qualifier */
                is_atomic = true;
                (void)advance(p);
            }
            continue;
        }
        if (t->kind == TOK_KW_ALIGNAS) {
            any = true;
            (void)advance(p);
            (void)expect(p, TOK_LPAREN, "'('");
            uint32_t al = 1u;
            if (is_typename_start(p, peek(p))) {
                ZeusType *at = parse_type_name(p);
                al = at->align;
            } else {
                int64_t av = 0;
                (void)parse_const_int_expr(p, &av);
                if (av == 0) {
                    al = 0u; /* C11 6.7.5p6: _Alignas(0) has no effect */
                } else if (av < 0 || !zeus_is_pow2_u64((uint64_t)av)) {
                    parse_error(p, tok_loc(p, t), "_Alignas requires a zero or positive power-of-two alignment");
                } else if ((uint64_t)av > (UINT64_C(1) << 28)) {
                    parse_error(p, tok_loc(p, t), "_Alignas alignment exceeds maximum supported alignment");
                } else {
                    al = (uint32_t)av;
                }
            }
            (void)expect(p, TOK_RPAREN, "')'");
            out->has_alignas = true;
            if (al > out->alignas_explicit) { out->alignas_explicit = al; }
            if (al > out->alignas_val) { out->alignas_val = al; }
            continue;
        }

        bool has_prim = has_void || has_bool || has_char || has_short || has_int ||
                        has_int128 || has_signed || has_unsigned || has_float || has_double ||
                        long_count > 0;

        if (t->kind == TOK_KW_VOID) { has_void = true; any = true; (void)advance(p); continue; }
        if (t->kind == TOK_KW_BOOL) { has_bool = true; any = true; (void)advance(p); continue; }
        if (t->kind == TOK_KW_CHAR || tok_is_ident_str(t, "__int8")) { has_char = true; any = true; (void)advance(p); continue; }
        if (t->kind == TOK_KW_SHORT || tok_is_ident_str(t, "__int16")) { has_short = true; any = true; (void)advance(p); continue; }
        if (t->kind == TOK_KW_INT || tok_is_ident_str(t, "__int32")) { has_int = true; any = true; (void)advance(p); continue; }
        if (tok_is_ident_str(t, "__int64")) { long_count += 2; any = true; (void)advance(p); continue; }
        if (tok_is_ident_str(t, "__int128")) { has_int128 = true; any = true; (void)advance(p); continue; }
        if (tok_is_ident_str(t, "__int128_t") && !has_prim && user_ty == NULL) {
            user_ty = p->ty_i128; any = true; (void)advance(p); continue;
        }
        if (tok_is_ident_str(t, "__uint128_t") && !has_prim && user_ty == NULL) {
            user_ty = p->ty_u128; any = true; (void)advance(p); continue;
        }
        if (t->kind == TOK_KW_LONG) { long_count++; any = true; (void)advance(p); continue; }
        if (t->kind == TOK_KW_SIGNED || tok_is_ident_str(t, "__signed") || tok_is_ident_str(t, "__signed__")) {
            has_signed = true; any = true; (void)advance(p); continue;
        }
        if (t->kind == TOK_KW_UNSIGNED) { has_unsigned = true; any = true; (void)advance(p); continue; }
        if (t->kind == TOK_KW_FLOAT) { has_float = true; any = true; (void)advance(p); continue; }
        if (t->kind == TOK_KW_DOUBLE) { has_double = true; any = true; (void)advance(p); continue; }

        if (t->kind == TOK_KW_STRUCT || t->kind == TOK_KW_UNION) {
            user_ty = parse_struct_or_union(p, t->kind == TOK_KW_UNION);
            any = true;
            continue;
        }
        if (t->kind == TOK_KW_ENUM) {
            user_ty = parse_enum_spec(p);
            any = true;
            continue;
        }
        if ((t->kind == TOK_KW_TYPEOF || t->kind == TOK_KW_TYPEOF_UNQUAL) &&
            user_ty == NULL && !has_prim) {
            bool unqual = (t->kind == TOK_KW_TYPEOF_UNQUAL);
            (void)advance(p);
            (void)expect(p, TOK_LPAREN, "'('");
            if (is_typename_start(p, peek(p))) {
                user_ty = parse_type_name(p);
            } else {
                ZeusExpr *te = parse_expr(p);
                user_ty = (te != NULL && te->type != NULL) ? te->type : p->ty_int;
            }
            (void)expect(p, TOK_RPAREN, "')'");
            if (unqual && user_ty != NULL) {
                user_ty = unqual_type(p, user_ty);
            }
            any = true;
            continue;
        }
        if (t->kind == TOK_IDENT && user_ty == NULL && !has_prim) {
            if (tok_is_ident_str(t, "__builtin_va_list")) {
                (void)advance(p);
                user_ty = get_builtin_va_list_type(p);
                any = true;
                continue;
            }
            if (tok_is_ident_str(t, "__typeof__") || tok_is_ident_str(t, "__typeof")) {
                (void)advance(p);
                (void)expect(p, TOK_LPAREN, "'('");
                if (is_typename_start(p, peek(p))) {
                    user_ty = parse_type_name(p);
                } else {
                    ZeusExpr *te = parse_expr(p);
                    user_ty = (te != NULL && te->type != NULL) ? te->type : p->ty_int;
                }
                (void)expect(p, TOK_RPAREN, "')'");
                any = true;
                continue;
            }
            if (tok_is_ident_str(t, "_Float16") || tok_is_ident_str(t, "__fp16")) {
                (void)advance(p);
                user_ty = p->ty_f16;
                any = true;
                continue;
            }
            ZeusType *td = lookup_typedef(p, t->text);
            if (td != NULL) {
                (void)advance(p);
                user_ty = td;
                any = true;
                continue;
            }
        }
        break;
    }

    if (!any) {
        parse_error(p, start_loc, "expected declaration specifier");
        return false;
    }

    ZeusType *base = user_ty;
    if (base == NULL) {
        if (has_void) { base = p->ty_void; }
        else if (has_bool) { base = p->ty_bool; }
        else if (has_float) { base = p->ty_float; }
        else if (has_double) { base = long_count > 0 ? p->ty_ldouble : p->ty_double; }
        else if (has_char) {
            base = has_unsigned ? p->ty_uchar : (has_signed ? p->ty_schar : p->ty_char);
        } else if (has_short) {
            base = has_unsigned ? p->ty_ushort : p->ty_short;
        } else if (has_int128) {
            base = has_unsigned ? p->ty_u128 : p->ty_i128;
        } else if (long_count >= 2) {
            base = has_unsigned ? p->ty_ullong : p->ty_llong;
        } else if (long_count == 1) {
            base = has_unsigned ? p->ty_ulong : p->ty_long;
        } else if (has_int || has_signed || has_unsigned) {
            base = has_unsigned ? p->ty_uint : p->ty_int;
        } else if (p->c23_mode && out->is_auto) {
            base = p->ty_auto;
        } else {
            base = p->ty_int;
        }
    } else {
        base = refresh_tag_type(base);
    }

    if (out->vec_attr_kind != 0u) {
        base = make_vector_type(p, base, out->vec_attr_kind, out->vec_attr_val, out->vec_attr_loc);
    }

    bool base_cloned = false;
    if (is_const || is_volatile || is_restrict || is_atomic) {
        if (is_atomic && (base->kind == TY_ARRAY || base->kind == TY_FUNC)) {
            parse_error(p, start_loc, "_Atomic qualifier cannot be applied to array or function type");
        }
        base = clone_type(p->arena, base);
        base_cloned = true;
        base->is_const |= is_const;
        base->is_volatile |= is_volatile;
        base->is_restrict |= is_restrict;
        base->is_atomic |= is_atomic;
        if (base->is_atomic &&
            (base->size == 1u || base->size == 2u || base->size == 4u || base->size == 8u ||
             (base->size == 16u && p->target->ptr_size == 8u)) &&
            base->align < (uint32_t)base->size) {
            base->align = (uint32_t)base->size;
        }
    }
    if (has_nullability && p->safec_mode && base->kind == TY_PTR &&
        (nullability != SC_NULL_UNSPEC || base->safec != NULL)) {
        if (!base_cloned) {
            base = clone_type(p->arena, base);
            base_cloned = true;
        }
        ZeusSafeCTypeMeta *m = safec_clone_type_meta(p->arena, base);
        m->nullability = nullability;
    }
    if (p->safec_mode && base->kind == TY_PTR &&
        (out->sc.bounds_kind != SC_BND_DEFAULT ||
         out->sc.ptr_kind != SC_PTR_DEFAULT ||
         out->sc.nullability != SC_NULL_UNSPEC ||
         out->sc.is_null_terminated ||
         out->sc.is_until_next_call ||
         out->sc.is_zeroed ||
         out->sc.is_noescape)) {
        if (!base_cloned) {
            base = clone_type(p->arena, base);
            base_cloned = true;
        }
        (void)safec_clone_type_meta(p->arena, base);
        safec_apply_attrs_to_type(p, base, &out->sc);
        out->sc.bounds_kind = SC_BND_DEFAULT;
        out->sc.bounds_tok_start = 0u;
        out->sc.bounds_tok_end = 0u;
        out->sc.ptr_kind = SC_PTR_DEFAULT;
        out->sc.nullability = SC_NULL_UNSPEC;
        out->sc.is_null_terminated = false;
        out->sc.is_until_next_call = false;
        out->sc.is_zeroed = false;
        out->sc.is_noescape = false;
    }
    if (p->safec_mode && out->sc.is_owned_handle) {
        if (!base_cloned) {
            base = clone_type(p->arena, base);
            base_cloned = true;
        }
        (void)safec_clone_type_meta(p->arena, base);
        safec_apply_attrs_to_type(p, base, &out->sc);
    }

    if (out->is_tls && (out->is_typedef || out->is_auto || out->is_register)) {
        parse_error(p, start_loc, "_Thread_local cannot be combined with typedef, auto, or register");
    }
    if (out->is_constexpr &&
        (out->is_extern || out->is_tls || out->is_typedef ||
         is_volatile || is_restrict || is_atomic)) {
        parse_error(p, start_loc,
                    "invalid specifier or qualifier combined with 'constexpr'");
    }
    if (p->c23_mode && out->is_auto && out->is_typedef) {
        parse_error(p, start_loc, "'auto' cannot be combined with 'typedef'");
    }
    if (out->has_alignas && (out->is_typedef || out->is_register)) {
        parse_error(p, start_loc, "_Alignas cannot be applied to typedef or register declaration");
    }

    out->type = base;
    return true;
}

/* ---------- Full C11 Declarator Parser ---------- */

static void propagate_decl_attrs(Parser *p, const ParsedAttrs *pa) {
    if (p->cur_decl_attrs == NULL || pa == NULL) { return; }
    if (pa->visibility != 0u) { p->cur_decl_attrs->visibility = pa->visibility; }
    if (pa->is_weak) { p->cur_decl_attrs->is_weak = true; }
    if (pa->is_noinline) { p->cur_decl_attrs->is_noinline = true; }
    if (pa->is_no_instrument) { p->cur_decl_attrs->is_no_instrument = true; }
    if (pa->is_noreturn) { p->cur_decl_attrs->is_noreturn = true; }
    if (pa->is_warn_unused) { p->cur_decl_attrs->is_warn_unused = true; }
    if (pa->is_unused) { p->cur_decl_attrs->is_unused = true; }
    if (pa->align > p->cur_decl_attrs->align) { p->cur_decl_attrs->align = pa->align; }
}

static ZeusType *parse_pointer_chain(Parser *p, ZeusType *ty) {
    if (p->cur_decl_attrs != NULL) {
        ParsedAttrs pre_pa;
        init_parsed_attrs(p, &pre_pa);
        parse_attributes_ext(p, &pre_pa);
        propagate_decl_attrs(p, &pre_pa);
    } else {
        skip_attributes(p);
    }
    while (match(p, TOK_STAR) || match(p, TOK_CARET)) {
        bool is_c = false, is_v = false, is_r = false, is_a = false;
        ParsedAttrs pa;
        init_parsed_attrs(p, &pa);
        for (;;) {
            if (match(p, TOK_KW_CONST)) { is_c = true; }
            else if (match(p, TOK_KW_VOLATILE)) { is_v = true; }
            else if (match(p, TOK_KW_RESTRICT)) { is_r = true; }
            else if (peek(p)->kind == TOK_KW_ATOMIC && peek_at(p, 1u)->kind != TOK_LPAREN) {
                (void)advance(p);
                is_a = true;
            }
            else if ((peek(p)->kind == TOK_LBRACKET && peek_at(p, 1u)->kind == TOK_LBRACKET) ||
                     tok_is_ident_str(peek(p), "__attribute__") ||
                     tok_is_ident_str(peek(p), "__attribute") ||
                     tok_is_ident_str(peek(p), "__declspec")) {
                parse_attributes_ext(p, &pa);
            } else if (tok_is_ident_str(peek(p), "__volatile") ||
                       tok_is_ident_str(peek(p), "__volatile__")) {
                (void)advance(p);
                is_v = true;
            } else if (tok_is_ident_str(peek(p), "__restrict") ||
                     tok_is_ident_str(peek(p), "__restrict__")) {
                (void)advance(p);
                is_r = true;
            } else if (parse_safec_bounds_quals(p, p->safec_mode ? &pa.sc : NULL)) {
                /* consumed Safe C nullability / bounds qualifier */
            } else {
                break;
            }
        }
        propagate_decl_attrs(p, &pa);
        if (!is_c && !is_v && !is_r && !is_a && !p->safec_mode) {
            ty = make_ptr_type_unqual(p, ty);
        } else {
            ty = make_ptr_type(p, ty);
            ty->is_const = is_c;
            ty->is_volatile = is_v;
            ty->is_restrict = is_r;
            ty->is_atomic = is_a;
        }
        if (p->safec_mode) {
            if (pa.sc.nullability == SC_NULL_UNSPEC && p->assume_nonnull) {
                pa.sc.has_any = true;
                pa.sc.nullability = SC_NULL_NONNULL;
            }
            if (pa.sc.has_any) {
                safec_apply_attrs_to_type(p, ty, &pa.sc);
            }
        }
        if (p->cur_decl_attrs != NULL) {
            ParsedAttrs post_pa;
            init_parsed_attrs(p, &post_pa);
            parse_attributes_ext(p, &post_pa);
            propagate_decl_attrs(p, &post_pa);
        } else {
            skip_attributes(p);
        }
    }
    return ty;
}

static ZeusType *parse_func_params(Parser *p, ZeusType *ret_ty,
                                  ParamInfo **out_params, uint32_t *out_param_count) {
    ZeusType *stack_ptypes[16];
    ParamInfo stack_pinfos[16];
    ZeusVar stack_pvars[16];
    ScopeVar stack_svs[16];
    ZeusType **ptypes = stack_ptypes;
    ParamInfo *pinfos = stack_pinfos;
    uint32_t count = 0u;
    uint32_t cap = 16u;
    bool is_variadic = false;
    bool is_unspec = false;
    ZeusArena *ephem_arena = (p->body_arena != NULL) ? p->body_arena : p->arena;

    if (peek(p)->kind == TOK_KW_VOID && peek_at(p, 1u)->kind == TOK_RPAREN) {
        (void)advance(p);
    } else if (peek(p)->kind == TOK_RPAREN) {
        is_unspec = true;
        if (!p->c23_mode && (cur_token_origin(p, peek(p)) & ZEUS_FILE_SYSTEM) == 0u) {
            (void)zeus_diag_warnf(p->diags, ZEUS_WARN_STRICT_PROTOTYPES, "strict-prototypes",
                                 tok_loc(p, peek(p)),
                                 "a function declaration without a prototype is deprecated in all versions of C");
        }
    } else {
        /* N1570 §6.2.1p7 / WG14 DR345: function prototype scope starts per parameter declarator */
        Scope param_scope;
        memset(&param_scope, 0, sizeof(param_scope));
        param_scope.parent = p->cur_scope;
        p->cur_scope = &param_scope;
        for (;;) {
            if (match(p, TOK_ELLIPSIS)) {
                is_variadic = true;
                break;
            }
            DeclSpec ds;
            if (!parse_decl_spec(p, &ds)) {
                break;
            }
            if (ds.is_tls) {
                parse_error(p, tok_loc(p, peek(p)), "_Thread_local is not allowed on function parameters");
            }
            if (ds.is_auto && p->c23_mode && (ds.type == p->ty_auto || ds.type->canon == p->ty_auto)) {
                parse_error(p, tok_loc(p, peek(p)), "'auto' is not allowed in function parameters");
                ds.type = p->ty_int;
            }
            if (ds.is_constexpr) {
                parse_error(p, tok_loc(p, peek(p)), "'constexpr' is not allowed on function parameters");
            }
            if (ds.has_alignas) {
                parse_error(p, tok_loc(p, peek(p)), "_Alignas cannot be applied to function parameters");
            }
            ZeusSourceLoc ploc = tok_loc(p, peek(p));
            ZeusStr pname = {NULL, 0u, 0u};
            ZeusType *pty = parse_declarator(p, ds.type, &pname, NULL, NULL, true);
            ParsedAttrs pattrs;
            init_parsed_attrs(p, &pattrs);
            pattrs.is_unused = ds.is_unused;
            if (p->safec_mode && ds.sc.has_any) {
                pattrs.sc = ds.sc;
            }
            for (;;) {
                bool got = parse_safec_bounds_quals(p, p->safec_mode ? &pattrs.sc : NULL);
                size_t before = p->pos;
                parse_attributes_ext(p, &pattrs);
                if (!got && p->pos == before) { break; }
            }
            if (pattrs.vec_attr_kind != 0u) {
                pty = make_vector_type(p, pty, pattrs.vec_attr_kind,
                                       pattrs.vec_attr_val, pattrs.vec_attr_loc);
            }
            if (pty->kind == TY_VOID) {
                parse_error(p, ploc, "parameter may not have 'void' type");
            }

            /* C11 6.7.6.3p7: array parameter decays to pointer (preserving inner [qualifiers]),
             * func decays to func ptr */
            bool was_static_arr = false;
            bool was_sized_arr = false;
            uint64_t decayed_arr_len = 0u;
            if (pty->kind == TY_ARRAY) {
                was_static_arr = (pty->safec != NULL && pty->safec->is_static_array_param);
                was_sized_arr = (!pty->is_incomplete && pty->array_len > 0u);
                decayed_arr_len = pty->array_len;
                if (!pty->is_const && !pty->is_volatile && !pty->is_restrict &&
                    !pty->is_atomic && pty->safec == NULL && !p->safec_mode) {
                    pty = make_ptr_type_unqual(p, pty->base);
                } else {
                    ZeusType *ptr = make_ptr_type(p, pty->base);
                    ptr->is_const = pty->is_const;
                    ptr->is_volatile = pty->is_volatile;
                    ptr->is_restrict = pty->is_restrict;
                    ptr->is_atomic = pty->is_atomic;
                    ptr->safec = pty->safec;
                    pty = ptr;
                }
            } else if (pty->kind == TY_FUNC) {
                pty = make_ptr_type_unqual(p, pty);
            }
            if (p->safec_mode && pattrs.sc.has_any) {
                pty = clone_type(p->arena, pty);
                (void)safec_clone_type_meta(p->arena, pty);
                safec_apply_attrs_to_type(p, pty, &pattrs.sc);
            }
            if (p->safec_mode && was_sized_arr && pty->kind == TY_PTR &&
                (pty->safec == NULL || pty->safec->bounds_kind == SC_BND_DEFAULT)) {
                pty = clone_type(p->arena, pty);
                ZeusSafeCTypeMeta *am = safec_clone_type_meta(p->arena, pty);
                am->decayed_array_len = decayed_arr_len;
                if (was_static_arr) {
                    /* C11 T buf[static N] => __counted_by(N) non-null pointer in Safe C */
                    am->is_static_array_param = true;
                    am->bounds_kind = SC_BND_COUNTED_BY;
                    am->bounds_ref_param = -1;
                    am->bounds_loc = ploc;
                    ZeusExpr *len_e = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
                    ZEUS_ASSERT(len_e != NULL);
                    len_e->kind = EXPR_INT_LIT;
                    len_e->loc = ploc;
                    len_e->type = (p->target->ptr_size == 4u)
                                      ? p->ty_uint
                                      : ((p->target->long_size == 8u) ? p->ty_ulong : p->ty_ullong);
                    len_e->int_val = decayed_arr_len;
                    am->bounds_expr = len_e;
                } else {
                    am->is_decayed_sized_array_param = true;
                }
            }

            if (pname.ptr != NULL) {
                ZeusVar *pvar;
                ScopeVar *sv;
                if (count < 16u) {
                    pvar = &stack_pvars[count];
                    memset(pvar, 0, sizeof(*pvar));
                    sv = &stack_svs[count];
                    memset(sv, 0, sizeof(*sv));
                } else {
                    pvar = ZEUS_ARENA_NEW(ephem_arena, ZeusVar);
                    sv = ZEUS_ARENA_NEW(ephem_arena, ScopeVar);
                    ZEUS_ASSERT(pvar != NULL && sv != NULL);
                }
                pvar->name = pname;
                pvar->type = pty;
                pvar->loc = ploc;
                pvar->is_param = true;
                sv->var = pvar;
                push_local_scope_var(p, sv, pname);
            }

            if (count >= cap) {
                uint32_t next_cap = cap * 2u;
                ZeusType **nt = ZEUS_ARENA_NEW_ARRAY(p->arena, ZeusType *, next_cap);
                ParamInfo *ni = ZEUS_ARENA_NEW_ARRAY(ephem_arena, ParamInfo, next_cap);
                memcpy(nt, ptypes, sizeof(ZeusType *) * count);
                memcpy(ni, pinfos, sizeof(ParamInfo) * count);
                ptypes = nt;
                pinfos = ni;
                cap = next_cap;
            }
            ptypes[count] = pty;
            pinfos[count].type = pty;
            pinfos[count].name = pname;
            pinfos[count].loc = ploc;
            pinfos[count].is_unused = pattrs.is_unused;
            if (p->safec_mode && pattrs.sc.has_any) {
                ParsedSafeCAttrs *psc = ZEUS_ARENA_NEW(ephem_arena, ParsedSafeCAttrs);
                *psc = pattrs.sc;
                pinfos[count].sc = psc;
            } else {
                pinfos[count].sc = NULL;
            }
            count++;

            if (!match(p, TOK_COMMA)) {
                break;
            }
        }
        pop_scope(p);
    }
    (void)expect(p, TOK_RPAREN, "')'");

    ZeusType **final_ptypes = NULL;
    ParamInfo *final_pinfos = NULL;
    if (count > 0u) {
        if (ptypes == stack_ptypes) {
            final_ptypes = ZEUS_ARENA_NEW_ARRAY(p->arena, ZeusType *, count);
            memcpy(final_ptypes, stack_ptypes, sizeof(ZeusType *) * count);
            if (out_params != NULL) {
                final_pinfos = ZEUS_ARENA_NEW_ARRAY(ephem_arena, ParamInfo, count);
                memcpy(final_pinfos, stack_pinfos, sizeof(ParamInfo) * count);
            }
        } else {
            final_ptypes = ptypes;
            final_pinfos = pinfos;
        }
    }

    ZeusType *fty = ZEUS_ARENA_NEW(p->arena, ZeusType);
    fty->kind = TY_FUNC;
    fty->ret = ret_ty;
    fty->param_types = final_ptypes;
    fty->param_count = count;
    fty->is_variadic = is_variadic;
    fty->is_unspecified_params = is_unspec;

    /* Resolve single-identifier __counted_by(param) / _In_pool_of(param) references
     * directly on function-pointer / typedef TY_FUNC types so [SC0130] fnptr promise
     * matching works identically to regular function declarations! */
    if (p->safec_mode && count > 0u) {
        for (uint32_t pi = 0u; pi <= count; pi++) {
            ZeusType *t = (pi < count) ? final_ptypes[pi] : fty->ret;
            if (t == NULL || t->kind != TY_PTR || t->safec == NULL) { continue; }
            ZeusSafeCTypeMeta *tm = t->safec;
            if (tm->bounds_ref_param < 0 &&
                tm->bounds_tok_end == tm->bounds_tok_start + 1u &&
                tm->bounds_tok_start < p->eff_limit &&
                p->tokens[tm->bounds_tok_start].kind == TOK_IDENT) {
                ZeusStr bname = p->tokens[tm->bounds_tok_start].text;
                for (uint32_t j = 0u; j < count; j++) {
                    if (pinfos[j].name.ptr != NULL &&
                        pinfos[j].name.len == bname.len &&
                        memcmp(pinfos[j].name.ptr, bname.ptr, bname.len) == 0) {
                        tm->bounds_ref_param = (int32_t)j;
                        break;
                    }
                }
            }
            if (tm->pool_ref_param < 0 && tm->pool_ref_name.ptr != NULL) {
                for (uint32_t j = 0u; j < count; j++) {
                    if (pinfos[j].name.ptr != NULL &&
                        pinfos[j].name.ptr == tm->pool_ref_name.ptr) {
                        tm->pool_ref_param = (int32_t)j;
                        break;
                    }
                }
            }
        }
    }
    fty->is_complete = true;

    if (out_params != NULL) { *out_params = final_pinfos; }
    if (out_param_count != NULL) { *out_param_count = count; }
    return fty;
}

static ZeusType *parse_type_suffix(Parser *p, ZeusType *base,
                                  ParamInfo **out_params, uint32_t *out_param_count) {
    if (peek(p)->kind != TOK_LPAREN && peek(p)->kind != TOK_LBRACKET) {
        return base;
    }
    if (!enter_depth(p)) {
        return base;
    }
    ZeusType *res = base;
    if (match(p, TOK_LPAREN)) {
        res = parse_func_params(p, base, out_params, out_param_count);
        /* Note: C forbids functions returning functions or arrays directly, so done */
    } else if (match(p, TOK_LBRACKET)) {
        ZeusSourceLoc loc = tok_loc(p, &p->tokens[p->pos - 1u]);
        /* Capture optional C11 static/qualifiers inside [ ] (e.g. int a[const restrict 2]) */
        bool arr_static = false;
        bool arr_c = false, arr_v = false, arr_r = false, arr_a = false;
        bool arr_has_null = false;
        uint8_t arr_null = SC_NULL_UNSPEC;
        for (;;) {
            if (match(p, TOK_KW_STATIC)) { arr_static = true; continue; }
            if (match(p, TOK_KW_CONST)) { arr_c = true; continue; }
            if (match(p, TOK_KW_VOLATILE)) { arr_v = true; continue; }
            if (match(p, TOK_KW_RESTRICT)) { arr_r = true; continue; }
            if (peek(p)->kind == TOK_KW_ATOMIC && peek_at(p, 1u)->kind != TOK_LPAREN) {
                (void)advance(p);
                arr_a = true;
                continue;
            }
            uint8_t nq = SC_NULL_UNSPEC;
            if (is_nullability_qual_tok(peek(p), &nq)) {
                (void)advance(p);
                arr_has_null = true;
                arr_null = nq;
                continue;
            }
            break;
        }
        bool is_inc = false;
        uint64_t len = 0u;
        if (peek(p)->kind == TOK_RBRACKET) {
            is_inc = true;
        } else if (peek(p)->kind == TOK_STAR && peek_at(p, 1u)->kind == TOK_RBRACKET) {
            (void)advance(p);
            is_inc = true;
        } else {
            int64_t v = 0;
            (void)parse_const_int_expr_ex(p, true, &v);
            if (v < 0) {
                parse_error(p, loc, "negative array size");
                v = 1;
            }
            len = (uint64_t)v;
        }
        (void)expect(p, TOK_RBRACKET, "']'");
        ZeusType *elem = parse_type_suffix(p, base, out_params, out_param_count);
        if (elem->kind == TY_FUNC) {
            parse_error(p, loc, "declaration of array of functions is not allowed");
        } else if (elem->is_incomplete || elem->kind == TY_VOID) {
            parse_error(p, loc, "array has incomplete element type");
        }
        ZeusType *arr = make_array_type(p, elem, len, is_inc, loc);
        arr->is_const = arr_c;
        arr->is_volatile = arr_v;
        arr->is_restrict = arr_r;
        arr->is_atomic = arr_a;
        if (p->safec_mode && ((arr_has_null && arr_null != SC_NULL_UNSPEC) || arr_static)) {
            ZeusSafeCTypeMeta *m = safec_ensure_type_meta(p->arena, arr);
            if (arr_has_null && arr_null != SC_NULL_UNSPEC) {
                m->nullability = arr_null;
            }
            if (arr_static) {
                m->is_static_array_param = true;
            }
        }
        res = arr;
    }
    leave_depth(p);
    return res;
}

ZeusType *parse_declarator(Parser *p, ZeusType *base, ZeusStr *out_name,
                                 ParamInfo **out_params, uint32_t *out_param_count,
                                 bool allow_abstract) {
    if (!enter_depth(p)) {
        return base;
    }

    ZeusType *ty = parse_pointer_chain(p, base);

    /* Parenthesized declarator: e.g. `int (*fp)(int, int)` vs abstract func param `(int)` */
    if (peek(p)->kind == TOK_LPAREN) {
        bool is_grouped = true;
        if (allow_abstract) {
            const ZeusToken *next = peek_at(p, 1u);
            if (next->kind == TOK_RPAREN ||
                (is_typename_start(p, next) &&
                 !tok_is_ident_str(next, "__attribute__") &&
                 !tok_is_ident_str(next, "__attribute") &&
                 !tok_is_ident_str(next, "__declspec") &&
                 !tok_is_ident_str(next, "__cdecl") &&
                 !tok_is_ident_str(next, "__stdcall") &&
                 !tok_is_ident_str(next, "__fastcall") &&
                 !tok_is_ident_str(next, "__thiscall"))) {
                is_grouped = false;
            }
        }
        if (is_grouped) {
            size_t save_pos = p->pos;
            (void)advance(p); /* '(' */
            /* Skip inner declarator tokens to parse outer suffixes first */
            int depth = 1;
            while (peek(p)->kind != TOK_EOF && depth > 0) {
                ZeusTokenKind k = advance(p)->kind;
                if (k == TOK_LPAREN) { depth++; }
                else if (k == TOK_RPAREN) { depth--; }
            }
            ParamInfo *outer_params = NULL;
            uint32_t outer_param_count = 0;
            ZeusType *outer = parse_type_suffix(
                p, ty, out_params != NULL ? &outer_params : NULL,
                out_param_count != NULL ? &outer_param_count : NULL);
            size_t end_pos = p->pos;

            p->pos = save_pos + 1u;
            ZeusType *res = parse_declarator(p, outer, out_name, out_params, out_param_count,
                                            allow_abstract);
            p->pos = end_pos;
            if (res == outer && out_params != NULL && *out_params == NULL && outer_params != NULL) {
                *out_params = outer_params;
                if (out_param_count != NULL) {
                    *out_param_count = outer_param_count;
                }
            }
            leave_depth(p);
            return res;
        }
    }

    if (peek(p)->kind == TOK_IDENT) {
        const ZeusToken *id = advance(p);
        if (out_name != NULL) {
            *out_name = id->text;
        }
    } else if (!allow_abstract) {
        parse_error(p, tok_loc(p, peek(p)), "expected identifier in declarator");
    }

    ty = parse_type_suffix(p, ty, out_params, out_param_count);
    leave_depth(p);
    return ty;
}

ZeusType *parse_type_name(Parser *p) {
    DeclSpec ds;
    ZeusSourceLoc loc = tok_loc(p, peek(p));
    if (!parse_decl_spec(p, &ds)) {
        return p->ty_int;
    }
    if (p->c23_mode && ds.type != NULL && (ds.type == p->ty_auto || ds.type->canon == p->ty_auto)) {
        parse_error(p, loc, "'auto' is not allowed in a type name");
        return p->ty_int;
    }
    return parse_declarator(p, ds.type, NULL, NULL, NULL, true);
}

/* ---------- Conversions, Promotions & Decay ---------- */

