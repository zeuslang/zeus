#include "frontend/parser_internal.h"

/* ---------- Safe C Metadata & Attribute Parsing ---------- */

uint8_t cur_token_origin(const Parser *p, const ZeusToken *t) {
    if (p->tok_list == NULL || p->tok_list->file_flags == NULL || t == NULL) {
        return 0u;
    }
    if (t->file_id >= p->tok_list->file_count) {
        return 0u;
    }
    return p->tok_list->file_flags[t->file_id];
}

bool token_macro_from_system_header(const Parser *p, const ZeusToken *t) {
    if ((cur_token_origin(p, t) & ZEUS_FILE_SYSTEM) != 0u) {
        return true;
    }
    if (p->tok_list == NULL || p->tokens == NULL || t < p->tokens ||
        (size_t)(t - p->tokens) >= p->count) {
        return false;
    }
    uint32_t tidx = (uint32_t)(t - p->tokens);
    uint32_t tid = zeus_token_list_find_trace(p->tok_list, tidx);
    uint32_t guard = 0u;
    while (tid != UINT32_MAX && tid < p->tok_list->macro_trace_count && guard < 64u) {
        const ZeusMacroTrace *tr = &p->tok_list->macro_traces[tid];
        if (tr->def_loc.filename != NULL && p->tok_list->file_flags != NULL) {
            for (uint32_t fi = 0u; fi < p->tok_list->file_count; fi++) {
                if (p->tok_list->files[fi] != NULL &&
                    (p->tok_list->files[fi] == tr->def_loc.filename ||
                     strcmp(p->tok_list->files[fi], tr->def_loc.filename) == 0)) {
                    if ((p->tok_list->file_flags[fi] & ZEUS_FILE_SYSTEM) != 0u) {
                        return true;
                    }
                    break;
                }
            }
        }
        tid = tr->parent;
        guard++;
    }
    return false;
}

static ZeusSafeCProgMeta *safec_ensure_prog_meta(Parser *p) {
    if (p->safec_prog == NULL) {
        p->safec_prog = ZEUS_ARENA_NEW(p->decl_arena, ZeusSafeCProgMeta);
    }
    return p->safec_prog;
}

uint32_t safec_add_unsafe_region(Parser *p, ZeusSourceLoc loc, const char *kind,
                                        uint8_t origin) {
    if (!p->safec_mode) { return UINT32_MAX; }
    ZeusSafeCProgMeta *pm = safec_ensure_prog_meta(p);
    if (pm->unsafe_region_count >= pm->unsafe_region_cap) {
        uint32_t ncap = pm->unsafe_region_cap != 0u ? pm->unsafe_region_cap * 2u : 32u;
        ZeusSafeCUnsafeRegion *nr = ZEUS_ARENA_NEW_ARRAY(p->decl_arena, ZeusSafeCUnsafeRegion, ncap);
        if (pm->unsafe_region_count > 0u) {
            memcpy(nr, pm->unsafe_regions, sizeof(ZeusSafeCUnsafeRegion) * pm->unsafe_region_count);
        }
        pm->unsafe_regions = nr;
        pm->unsafe_region_cap = ncap;
    }
    uint32_t id = pm->unsafe_region_count++;
    ZeusSafeCUnsafeRegion *r = &pm->unsafe_regions[id];
    r->id = id;
    r->loc = loc;
    r->kind = kind;
    r->used = false;
    r->is_system_or_legacy = ((origin & (ZEUS_FILE_SYSTEM | ZEUS_FILE_LEGACY)) != 0u);
    return id;
}

void safec_add_notice(Parser *p, ZeusSourceLoc loc, ZeusStr name, uint8_t kind,
                             uint8_t origin) {
    if (!p->safec_mode) { return; }
    ZeusSafeCProgMeta *pm = safec_ensure_prog_meta(p);
    ZeusSafeCParseNotice *n = ZEUS_ARENA_NEW(p->decl_arena, ZeusSafeCParseNotice);
    n->loc = loc;
    n->name = name;
    n->kind = kind;
    n->origin_flags = origin;
    n->unsafe_region_id = p->cur_unsafe_region;
    if (pm->notices_tail == NULL) {
        pm->notices = n;
        pm->notices_tail = n;
    } else {
        pm->notices_tail->next = n;
        pm->notices_tail = n;
    }
}

void apply_pragma_safec(Parser *p) {
    const ZeusToken *t = advance(p);
    ZeusSourceLoc loc = tok_loc(p, t);
    uint8_t origin = cur_token_origin(p, t);
    ZeusSafeCPragmaKind pk = (ZeusSafeCPragmaKind)t->int_suffix;
    if (pk == SC_PRAGMA_ASSUME_NONNULL_BEGIN) {
        p->assume_nonnull = true;
    } else if (pk == SC_PRAGMA_ASSUME_NONNULL_END) {
        p->assume_nonnull = false;
    } else if (pk == SC_PRAGMA_LEGACY) {
        safec_add_notice(p, loc, t->text, 5u, origin);
    } else if (pk == SC_PRAGMA_UNKNOWN) {
        safec_add_notice(p, loc, t->text, 0u, origin);
    }
}

ZeusSafeCTypeMeta *safec_ensure_type_meta(ZeusArena *arena, ZeusType *ty) {
    if (ty == NULL) { return NULL; }
    if (ty->safec == NULL) {
        ty->safec = ZEUS_ARENA_NEW(arena, ZeusSafeCTypeMeta);
        ty->safec->bounds_ref_param = -1;
        ty->safec->pool_ref_param = -1;
    }
    return ty->safec;
}

ZeusSafeCTypeMeta *safec_clone_type_meta(ZeusArena *arena, ZeusType *ty) {
    if (ty == NULL) { return NULL; }
    ZeusSafeCTypeMeta *m = ZEUS_ARENA_NEW(arena, ZeusSafeCTypeMeta);
    if (ty->safec != NULL) {
        *m = *ty->safec;
    } else {
        m->bounds_ref_param = -1;
        m->pool_ref_param = -1;
    }
    ty->safec = m;
    return m;
}

ZeusSafeCFuncMeta *safec_ensure_func_meta(ZeusArena *arena, ZeusFunc *fn) {
    if (fn == NULL) { return NULL; }
    if (fn->safec == NULL) {
        fn->safec = ZEUS_ARENA_NEW(arena, ZeusSafeCFuncMeta);
        fn->safec->unsafe_region_id = UINT32_MAX;
    }
    return fn->safec;
}

static ZeusSafeCDeclMeta *safec_ensure_decl_meta(ZeusArena *arena, ZeusSafeCDeclMeta **slot) {
    if (*slot == NULL) {
        *slot = ZEUS_ARENA_NEW(arena, ZeusSafeCDeclMeta);
        (*slot)->unsafe_region_id = UINT32_MAX;
    }
    return *slot;
}

static void safec_append_expr_item(ZeusArena *arena, ZeusSafeCExprItem **head,
                                   uint32_t tok_start, uint32_t tok_end, ZeusSourceLoc loc) {
    ZeusSafeCExprItem *it = ZEUS_ARENA_NEW(arena, ZeusSafeCExprItem);
    it->tok_start = tok_start;
    it->tok_end = tok_end;
    it->loc = loc;
    if (*head == NULL) {
        *head = it;
    } else {
        ZeusSafeCExprItem *cur = *head;
        while (cur->next != NULL) { cur = cur->next; }
        cur->next = it;
    }
}

void safec_merge_parsed_attrs(ParsedSafeCAttrs *dst, const ParsedSafeCAttrs *src) {
    if (src == NULL || !src->has_any) { return; }
    dst->has_any = true;
    if (src->is_unsafe) { dst->is_unsafe = true; }
    if (src->ptr_kind != SC_PTR_DEFAULT) { dst->ptr_kind = src->ptr_kind; }
    if (src->nullability != SC_NULL_UNSPEC) { dst->nullability = src->nullability; }
    if (src->param_flow != SC_FLOW_NONE) { dst->param_flow = src->param_flow; }
    if (src->bounds_kind != SC_BND_DEFAULT) {
        dst->bounds_kind = src->bounds_kind;
        dst->bounds_tok_start = src->bounds_tok_start;
        dst->bounds_tok_end = src->bounds_tok_end;
        dst->bounds_loc = src->bounds_loc;
        dst->terminated_val = src->terminated_val;
    }
    if (src->is_noescape) { dst->is_noescape = true; }
    if (src->is_lifetime_bound) { dst->is_lifetime_bound = true; }
    if (src->is_inits) { dst->is_inits = true; }
    if (src->is_inits_on_zero) { dst->is_inits_on_zero = true; }
    if (src->is_consumes_on_nonnull) { dst->is_consumes_on_nonnull = true; }
    if (src->is_owned_handle) {
        dst->is_owned_handle = true;
        dst->owned_sentinel = src->owned_sentinel;
    }
    if (src->has_lock_rank) {
        dst->has_lock_rank = true;
        dst->lock_rank = src->lock_rank;
    }
    if (src->is_until_next_call) { dst->is_until_next_call = true; }
    if (src->is_zeroed) { dst->is_zeroed = true; }
    if (src->is_send) { dst->is_send = true; }
    if (src->is_view) { dst->is_view = true; }
    if (src->is_interface) { dst->is_interface = true; dst->is_view = true; }
    if (src->is_private) { dst->is_private = true; }
    if (src->is_capability) { dst->is_capability = true; dst->capability_name = src->capability_name; }
    if (src->is_no_padding) { dst->is_no_padding = true; }
    if (src->is_must_init) { dst->is_must_init = true; }
    if (src->is_distinct) { dst->is_distinct = true; }
    if (src->is_packed) { dst->is_packed = true; }
    if (src->is_null_terminated) { dst->is_null_terminated = true; }
    if (src->bounds_proven) { dst->bounds_proven = true; }
    if (src->bounds_unproven) { dst->bounds_unproven = true; }
    if (src->no_bounds_checks) { dst->no_bounds_checks = true; }
    if (src->owned_by_fn.ptr != NULL) { dst->owned_by_fn = src->owned_by_fn; }
    if (src->pool_ref_name.ptr != NULL) { dst->pool_ref_name = src->pool_ref_name; }
    if (src->tagged_by_field.ptr != NULL) { dst->tagged_by_field = src->tagged_by_field; }
    if (src->is_malloc_attr) { dst->is_malloc_attr = true; }
    if (src->has_dealloc) {
        dst->has_dealloc = true;
        dst->dealloc_fn = src->dealloc_fn;
        dst->dealloc_arg_idx = src->dealloc_arg_idx;
    }
    if (src->has_alloc_size) {
        dst->has_alloc_size = true;
        dst->alloc_size_arg1 = src->alloc_size_arg1;
        dst->alloc_size_arg2 = src->alloc_size_arg2;
    }
    if (src->has_alloc_align) {
        dst->has_alloc_align = true;
        dst->alloc_align_arg = src->alloc_align_arg;
    }
    if (src->has_format) {
        dst->has_format = true;
        dst->format_is_scanf = src->format_is_scanf;
        dst->format_str_idx = src->format_str_idx;
        dst->format_va_idx = src->format_va_idx;
    }
    if (src->has_callback) {
        dst->has_callback = true;
        dst->callback_fn_idx = src->callback_fn_idx;
        dst->callback_user_idx = src->callback_user_idx;
        if (src->callback_fn_name.ptr != NULL) { dst->callback_fn_name = src->callback_fn_name; }
        if (src->callback_user_name.ptr != NULL) { dst->callback_user_name = src->callback_user_name; }
    }
    if (src->is_pure) { dst->is_pure = true; }
    if (src->is_const_fn) { dst->is_const_fn = true; }
    if (src->is_warn_unused) { dst->is_warn_unused = true; }
    if (src->is_unavailable) { dst->is_unavailable = true; dst->unavailable_msg = src->unavailable_msg; }
    if (src->is_deprecated) { dst->is_deprecated = true; if (src->deprecated_msg.ptr != NULL) { dst->deprecated_msg = src->deprecated_msg; } }
    if (src->allow_deprecated) { dst->allow_deprecated = true; }
    if (src->is_no_recurse) { dst->is_no_recurse = true; }
    if (src->is_no_sanitize) { dst->is_no_sanitize = true; }
    if (src->is_no_stack_protector) { dst->is_no_stack_protector = true; }
    if (src->has_section) { dst->has_section = true; }
    if (src->has_guarded_by) {
        dst->has_guarded_by = true;
        dst->guarded_tok_start = src->guarded_tok_start;
        dst->guarded_tok_end = src->guarded_tok_end;
        dst->guarded_loc = src->guarded_loc;
    }
    if (src->has_pt_guarded_by) {
        dst->has_pt_guarded_by = true;
        dst->pt_guarded_tok_start = src->pt_guarded_tok_start;
        dst->pt_guarded_tok_end = src->pt_guarded_tok_end;
    }
    if (src->pre_conds != NULL) {
        ZeusSafeCExprItem **pp = &dst->pre_conds;
        while (*pp != NULL) { pp = &(*pp)->next; }
        *pp = src->pre_conds;
    }
    if (src->post_conds != NULL) {
        ZeusSafeCExprItem **pp = &dst->post_conds;
        while (*pp != NULL) { pp = &(*pp)->next; }
        *pp = src->post_conds;
    }
    if (src->requires_locks != NULL) {
        ZeusSafeCExprItem **pp = &dst->requires_locks;
        while (*pp != NULL) { pp = &(*pp)->next; }
        *pp = src->requires_locks;
    }
    if (src->acquires_locks != NULL) {
        ZeusSafeCExprItem **pp = &dst->acquires_locks;
        while (*pp != NULL) { pp = &(*pp)->next; }
        *pp = src->acquires_locks;
    }
    if (src->releases_locks != NULL) {
        ZeusSafeCExprItem **pp = &dst->releases_locks;
        while (*pp != NULL) { pp = &(*pp)->next; }
        *pp = src->releases_locks;
    }
    if (src->excludes_locks != NULL) {
        ZeusSafeCExprItem **pp = &dst->excludes_locks;
        while (*pp != NULL) { pp = &(*pp)->next; }
        *pp = src->excludes_locks;
    }
    if (src->acquired_before_locks != NULL) {
        ZeusSafeCExprItem **pp = &dst->acquired_before_locks;
        while (*pp != NULL) { pp = &(*pp)->next; }
        *pp = src->acquired_before_locks;
    }
    if (src->acquired_after_locks != NULL) {
        ZeusSafeCExprItem **pp = &dst->acquired_after_locks;
        while (*pp != NULL) { pp = &(*pp)->next; }
        *pp = src->acquired_after_locks;
    }
    if (src->when_vals != NULL) {
        ZeusSafeCExprItem **pp = &dst->when_vals;
        while (*pp != NULL) { pp = &(*pp)->next; }
        *pp = src->when_vals;
    }
    if (src->has_unknown_attr && !dst->has_unknown_attr) {
        dst->has_unknown_attr = true;
        dst->unknown_attr_name = src->unknown_attr_name;
        dst->unknown_attr_loc = src->unknown_attr_loc;
    }
}

static bool is_known_gnu_attr(const char *s) {
    if (s == NULL) { return true; }
    /* Strip optional surrounding double underscores */
    char buf[64];
    size_t n = strlen(s);
    if (n >= 4u && s[0] == '_' && s[1] == '_' && s[n - 1u] == '_' && s[n - 2u] == '_') {
        size_t inner = n - 4u;
        if (inner < sizeof(buf)) {
            memcpy(buf, s + 2u, inner);
            buf[inner] = '\0';
            s = buf;
        }
    }
    static const char *const k_known[] = {
        "aligned", "weak", "unused", "constructor", "destructor", "annotate",
        "annotate_type", "safec_pre", "safec_post", "safec_when", "safec_lock_rank", "capability", "guarded_by",
        "pt_guarded_by", "requires_capability", "acquire_capability", "release_capability",
        "locks_excluded", "acquired_before", "acquired_after",
        "malloc", "alloc_size", "alloc_align", "format", "callback", "pure", "const",
        "warn_unused_result", "unavailable", "packed", "no_sanitize", "no_stack_protector",
        "section", "noreturn", "nonnull", "returns_nonnull", "always_inline", "noinline",
        "no_instrument_function", "lifetimebound",
        "cold", "hot", "format_arg", "deprecated", "availability", "visibility",
        "fallthrough", "may_alias", "transparent_union", "sentinel", "nothrow", "leaf",
        "artificial", "gnu_inline", "used", "overloadable", "diagnose_if",
        "pass_object_size", "enable_if", "swift_name", "swift_attr", "objc_boxable",
        "cf_returns_retained", "ns_returns_retained", "flag_enum", "enum_extensibility",
        "designated_init", "returns_twice", "noescape", "counted_by", "sized_by",
        "ended_by", "counted_by_or_null", "sized_by_or_null", "null_terminated",
        "ownership_returns", "ownership_takes", "ownership_holds", "deprecated",
        "cleanup", "mode", "vector_size", "ext_vector_type", "align_value",
        "assume_aligned", "artificial", "flatten", "noclone", "leaf",
        "export_name", "import_module", "import_name",
        "require_explicit_initialization"
    };
    for (size_t i = 0u; i < sizeof(k_known) / sizeof(k_known[0]); i++) {
        if (strcmp(s, k_known[i]) == 0) { return true; }
    }
    return false;
}

static bool attr_name_eq(const ZeusToken *at, const char *base) {
    if (at == NULL || at->kind != TOK_IDENT || at->text.ptr == NULL) { return false; }
    const char *s = at->text.ptr;
    size_t bl = strlen(base);
    if (at->text.len == bl && memcmp(s, base, bl) == 0) { return true; }
    if (at->text.len == bl + 4u && s[0] == '_' && s[1] == '_' &&
        s[bl + 2u] == '_' && s[bl + 3u] == '_' && memcmp(s + 2u, base, bl) == 0) {
        return true;
    }
    return false;
}

static const char *parse_attr_str_concat(Parser *p) {
    if (peek(p)->kind != TOK_STR_LIT) { return NULL; }
    const ZeusToken *first = advance(p);
    if (peek(p)->kind != TOK_STR_LIT) { return first->text.ptr; }
    char buf[512];
    size_t len = 0u;
    size_t n = first->text.len;
    if (n >= sizeof(buf)) { n = sizeof(buf) - 1u; }
    memcpy(buf, first->text.ptr, n);
    len = n;
    while (peek(p)->kind == TOK_STR_LIT) {
        const ZeusToken *t = advance(p);
        size_t rem = (sizeof(buf) - 1u) - len;
        size_t cp = t->text.len < rem ? t->text.len : rem;
        memcpy(buf + len, t->text.ptr, cp);
        len += cp;
    }
    buf[len] = '\0';
    return zeus_intern_n(p->interner, buf, len).ptr;
}

static void parse_safec_annotate_str(Parser *p, const char *s, const ZeusToken *arg2,
                                     ParsedSafeCAttrs *sc) {
    if (s == NULL || sc == NULL) { return; }
    sc->has_any = true;
    if (strcmp(s, "safec_owned") == 0) {
        sc->ptr_kind = SC_PTR_OWNED;
    } else if (strcmp(s, "safec_owned_by") == 0) {
        sc->ptr_kind = SC_PTR_OWNED;
        if (arg2 != NULL && arg2->kind == TOK_STR_LIT) {
            sc->owned_by_fn = zeus_intern_n(p->interner, arg2->text.ptr, arg2->text.len);
        }
    } else if (strcmp(s, "safec_static") == 0) {
        sc->ptr_kind = SC_PTR_STATIC;
    } else if (strcmp(s, "safec_unchecked") == 0) {
        sc->ptr_kind = SC_PTR_UNCHECKED;
    } else if (strcmp(s, "safec_empties") == 0) {
        sc->ptr_kind = SC_PTR_EMPTIES;
    } else if (strcmp(s, "safec_inits") == 0) {
        sc->is_inits = true;
    } else if (strcmp(s, "safec_inits_on_zero") == 0) {
        sc->is_inits_on_zero = true;
    } else if (strcmp(s, "safec_consumes_on_nonnull") == 0) {
        sc->is_consumes_on_nonnull = true;
    } else if (strcmp(s, "safec_noescape") == 0) {
        sc->is_noescape = true;
    } else if (strcmp(s, "safec_lifetime_bound") == 0) {
        sc->is_lifetime_bound = true;
    } else if (strcmp(s, "safec_until_next_call") == 0) {
        sc->is_until_next_call = true;
    } else if (strcmp(s, "safec_in_pool") == 0) {
        sc->ptr_kind = SC_PTR_IN_POOL;
    } else if (strcmp(s, "safec_in_pool_of") == 0) {
        sc->ptr_kind = SC_PTR_IN_POOL_OF;
        if (arg2 != NULL && arg2->kind == TOK_STR_LIT) {
            sc->pool_ref_name = zeus_intern_n(p->interner, arg2->text.ptr, arg2->text.len);
        }
    } else if (strcmp(s, "safec_resets_pool") == 0) {
        sc->ptr_kind = SC_PTR_RESETS_POOL;
    } else if (strcmp(s, "safec_zeroed") == 0) {
        sc->is_zeroed = true;
    } else if (strcmp(s, "safec_send") == 0) {
        sc->is_send = true;
    } else if (strcmp(s, "safec_view") == 0) {
        sc->is_view = true;
    } else if (strcmp(s, "safec_interface") == 0) {
        sc->is_interface = true;
        sc->is_view = true;
    } else if (strcmp(s, "safec_private") == 0) {
        sc->is_private = true;
    } else if (strcmp(s, "safec_bounds_proven") == 0) {
        sc->bounds_proven = true;
    } else if (strcmp(s, "safec_bounds_unproven") == 0) {
        sc->bounds_unproven = true;
    } else if (strcmp(s, "safec_no_bounds_checks") == 0) {
        sc->no_bounds_checks = true;
    } else if (strcmp(s, "safec_in") == 0) {
        sc->param_flow = SC_FLOW_IN;
    } else if (strcmp(s, "safec_out") == 0) {
        sc->param_flow = SC_FLOW_OUT;
    } else if (strcmp(s, "safec_inout") == 0) {
        sc->param_flow = SC_FLOW_INOUT;
    } else if (strcmp(s, "safec_no_padding") == 0) {
        sc->is_no_padding = true;
    } else if (strcmp(s, "safec_no_recurse") == 0) {
        sc->is_no_recurse = true;
    } else if (strcmp(s, "safec_must_init") == 0) {
        sc->is_must_init = true;
    } else if (strcmp(s, "safec_distinct") == 0) {
        sc->is_distinct = true;
    } else if (strcmp(s, "safec_allow_deprecated") == 0) {
        sc->allow_deprecated = true;
    } else if (strncmp(s, "safec_tagged_by:", 16u) == 0) {
        sc->tagged_by_field = zeus_intern(p->interner, s + 16u);
    }
}

static void capture_attr_expr_list(Parser *p, ZeusSafeCExprItem **list_out) {
    /* Current position is just after '(' of attribute argument list.
     * Captures comma-separated top-level argument token ranges until matching ')'. */
    int depth = 1;
    uint32_t item_start = (uint32_t)p->pos;
    ZeusSourceLoc item_loc = tok_loc(p, peek(p));
    while (peek(p)->kind != TOK_EOF && depth > 0) {
        const ZeusToken *t = peek(p);
        if (t->kind == TOK_LPAREN) {
            depth++;
            (void)advance(p);
        } else if (t->kind == TOK_RPAREN) {
            depth--;
            if (depth == 0) {
                uint32_t item_end = (uint32_t)p->pos;
                if (list_out != NULL && item_end > item_start) {
                    safec_append_expr_item(p->arena, list_out, item_start, item_end, item_loc);
                }
                (void)advance(p);
                break;
            }
            (void)advance(p);
        } else if (depth == 1 && t->kind == TOK_COMMA) {
            uint32_t item_end = (uint32_t)p->pos;
            if (list_out != NULL && item_end > item_start) {
                safec_append_expr_item(p->arena, list_out, item_start, item_end, item_loc);
            }
            (void)advance(p);
            item_start = (uint32_t)p->pos;
            item_loc = tok_loc(p, peek(p));
        } else {
            (void)advance(p);
        }
    }
}

/* ---------- Compatibility & Safe C Attribute Parsing ---------- */


static void parse_cxx_attr_list(Parser *p, ParsedAttrs *attrs) {
    /* Current tokens are '[' '[' */
    (void)advance(p);
    (void)advance(p);
    while (peek(p)->kind != TOK_EOF) {
        if (peek(p)->kind == TOK_RBRACKET && peek_at(p, 1u)->kind == TOK_RBRACKET) {
            (void)advance(p);
            (void)advance(p);
            return;
        }
        if (match(p, TOK_COMMA)) { continue; }
        const ZeusToken *t0 = peek(p);
        if (t0->kind != TOK_IDENT && t0->kind != TOK_KW_NORETURN) {
            (void)advance(p);
            continue;
        }
        ZeusSourceLoc aloc = tok_loc(p, t0);
        uint8_t origin = cur_token_origin(p, t0);
        ZeusStr ns = {NULL, 0u, 0u};
        ZeusStr aname = (t0->kind == TOK_KW_NORETURN)
                           ? zeus_intern(p->interner, "_Noreturn")
                           : t0->text;
        (void)advance(p);
        if (peek(p)->kind == TOK_COLON && peek_at(p, 1u)->kind == TOK_COLON) {
            (void)advance(p);
            (void)advance(p);
            ns = aname;
            if (peek(p)->kind == TOK_IDENT || peek(p)->kind == TOK_KW_NORETURN) {
                const ZeusToken *t1 = advance(p);
                aname = (t1->kind == TOK_KW_NORETURN)
                            ? zeus_intern(p->interner, "_Noreturn")
                            : t1->text;
            }
        }
        const char *an_norm = aname.ptr;
        size_t an_len = an_norm != NULL ? strlen(an_norm) : 0u;
        char an_buf[64];
        if (an_norm != NULL && an_len >= 5u && an_len < sizeof(an_buf) &&
            an_norm[0] == '_' && an_norm[1] == '_' &&
            an_norm[an_len - 1u] == '_' && an_norm[an_len - 2u] == '_') {
            memcpy(an_buf, an_norm + 2u, an_len - 4u);
            an_buf[an_len - 4u] = '\0';
            an_norm = an_buf;
        }
        if (match(p, TOK_LPAREN)) {
            if (an_norm != NULL && strcmp(an_norm, "suppress") == 0) {
                if (peek(p)->kind == TOK_STR_LIT) {
                    const ZeusToken *st = advance(p);
                    if (attrs != NULL && st->text.ptr != NULL &&
                        (strcmp(st->text.ptr, "safe-c") == 0 ||
                         strcmp(st->text.ptr, "safec") == 0)) {
                        attrs->sc.has_any = true;
                        attrs->sc.is_unsafe = true;
                    }
                }
            } else if (an_norm != NULL &&
                       (strcmp(an_norm, "annotate_type") == 0 ||
                        strcmp(an_norm, "annotate") == 0)) {
                const char *s1 = parse_attr_str_concat(p);
                const ZeusToken *s2 = NULL;
                if (match(p, TOK_COMMA) && peek(p)->kind == TOK_STR_LIT) { s2 = advance(p); }
                if (attrs != NULL && s1 != NULL) {
                    parse_safec_annotate_str(p, s1, s2, &attrs->sc);
                }
            } else if (ns.ptr == NULL && an_norm != NULL && strcmp(an_norm, "nodiscard") == 0) {
                if (attrs != NULL) {
                    attrs->is_warn_unused = true;
                    if (p->safec_mode) {
                        attrs->sc.has_any = true;
                        attrs->sc.is_warn_unused = true;
                    }
                }
            } else if (ns.ptr == NULL && an_norm != NULL && strcmp(an_norm, "deprecated") == 0) {
                const char *dmsg = parse_attr_str_concat(p);
                if (p->safec_mode && attrs != NULL) {
                    attrs->sc.has_any = true;
                    attrs->sc.is_deprecated = true;
                    if (dmsg != NULL) {
                        attrs->sc.deprecated_msg = zeus_intern(p->interner, dmsg);
                    }
                }
            } else if (an_norm != NULL && strcmp(an_norm, "visibility") == 0 &&
                       (ns.ptr == NULL || strcmp(ns.ptr, "gnu") == 0 ||
                        strcmp(ns.ptr, "__gnu__") == 0 || strcmp(ns.ptr, "clang") == 0)) {
                const char *vstr = parse_attr_str_concat(p);
                if (attrs != NULL && vstr != NULL) {
                    if (strcmp(vstr, "hidden") == 0 || strcmp(vstr, "internal") == 0) {
                        attrs->visibility = 2u;
                    } else if (strcmp(vstr, "protected") == 0) {
                        attrs->visibility = 3u;
                    } else if (strcmp(vstr, "default") == 0) {
                        attrs->visibility = 1u;
                    }
                }
            } else if (p->safec_mode && attrs != NULL &&
                       (origin & (ZEUS_FILE_SYSTEM | ZEUS_FILE_LEGACY)) == 0u) {
                attrs->sc.has_any = true;
                if (!attrs->sc.has_unknown_attr) {
                    attrs->sc.has_unknown_attr = true;
                    attrs->sc.unknown_attr_name = aname;
                    attrs->sc.unknown_attr_loc = aloc;
                }
            }
            int depth = 1;
            while (peek(p)->kind != TOK_EOF && depth > 0) {
                ZeusTokenKind k = advance(p)->kind;
                if (k == TOK_LPAREN) { depth++; }
                else if (k == TOK_RPAREN) { depth--; }
            }
        } else {
            bool std_c23 = (ns.ptr == NULL && an_norm != NULL &&
                            (strcmp(an_norm, "maybe_unused") == 0 ||
                             strcmp(an_norm, "nodiscard") == 0 ||
                             strcmp(an_norm, "noreturn") == 0 ||
                             strcmp(an_norm, "_Noreturn") == 0 ||
                             strcmp(an_norm, "fallthrough") == 0 ||
                             strcmp(an_norm, "deprecated") == 0 ||
                             strcmp(an_norm, "unsequenced") == 0 ||
                             strcmp(an_norm, "reproducible") == 0));
            if (std_c23 && attrs != NULL && strcmp(an_norm, "maybe_unused") == 0) {
                attrs->is_unused = true;
            } else if (std_c23 && attrs != NULL &&
                       (strcmp(an_norm, "noreturn") == 0 || strcmp(an_norm, "_Noreturn") == 0)) {
                attrs->is_noreturn = true;
            } else if (std_c23 && attrs != NULL &&
                       strcmp(an_norm, "nodiscard") == 0) {
                attrs->is_warn_unused = true;
                if (p->safec_mode) {
                    attrs->sc.has_any = true;
                    attrs->sc.is_warn_unused = true;
                }
            } else if (an_norm != NULL && attrs != NULL &&
                       strcmp(an_norm, "warn_unused_result") == 0) {
                attrs->is_warn_unused = true;
                if (p->safec_mode) {
                    attrs->sc.has_any = true;
                    attrs->sc.is_warn_unused = true;
                }
            } else if (std_c23 && p->safec_mode && attrs != NULL &&
                       strcmp(an_norm, "deprecated") == 0) {
                attrs->sc.has_any = true;
                attrs->sc.is_deprecated = true;
            } else if (an_norm != NULL && strcmp(an_norm, "lifetimebound") == 0) {
                if (p->safec_mode && attrs != NULL) {
                    attrs->sc.has_any = true;
                    attrs->sc.is_lifetime_bound = true;
                }
            } else if (an_norm != NULL &&
                       strcmp(an_norm, "require_explicit_initialization") == 0 &&
                       (ns.ptr == NULL || strcmp(ns.ptr, "clang") == 0 ||
                        strcmp(ns.ptr, "__clang__") == 0)) {
                if (p->safec_mode && attrs != NULL) {
                    attrs->sc.has_any = true;
                    attrs->sc.is_must_init = true;
                }
            } else if (!std_c23 && p->safec_mode && attrs != NULL &&
                       (origin & (ZEUS_FILE_SYSTEM | ZEUS_FILE_LEGACY)) == 0u) {
                attrs->sc.has_any = true;
                if (!attrs->sc.has_unknown_attr) {
                    attrs->sc.has_unknown_attr = true;
                    attrs->sc.unknown_attr_name = aname;
                    attrs->sc.unknown_attr_loc = aloc;
                }
            }
        }
    }
}

void parse_attributes_ext_slow(Parser *p, ParsedAttrs *attrs) {
    for (;;) {
        const ZeusToken *pt = peek(p);
        if (pt->kind == TOK_LBRACKET && peek_at(p, 1u)->kind == TOK_LBRACKET) {
            parse_cxx_attr_list(p, attrs);
            continue;
        }
        if (pt->kind != TOK_IDENT || pt->text.ptr == NULL || pt->text.ptr[0] != '_') {
            break;
        }
        if (pt->text.ptr[1] != '_') {
            if (p->target->os == ZEUS_OS_WINDOWS &&
                (tok_is_ident_str(pt, "_cdecl") ||
                 tok_is_ident_str(pt, "_stdcall") ||
                 tok_is_ident_str(pt, "_fastcall") ||
                 tok_is_ident_str(pt, "_thiscall"))) {
                (void)advance(p);
                continue;
            }
            break;
        }
        if (tok_is_ident_str(pt, "__attribute__") ||
            tok_is_ident_str(pt, "__attribute")) {
            uint8_t attr_origin = cur_token_origin(p, pt);
            (void)advance(p);
            if (!match(p, TOK_LPAREN)) { continue; }
            int depth = 1;
            while (peek(p)->kind != TOK_EOF && depth > 0) {
                const ZeusToken *at = advance(p);
                if (at->kind == TOK_LPAREN) {
                    depth++;
                } else if (at->kind == TOK_RPAREN) {
                    depth--;
                } else if (attrs != NULL && depth == 2 && attr_name_eq(at, "aligned")) {
                    if (match(p, TOK_LPAREN)) {
                        depth++;
                        int64_t av = 0;
                        if (parse_const_int_expr(p, &av)) {
                            if (av <= 0 || !zeus_is_pow2_u64((uint64_t)av)) {
                                parse_error(p, tok_loc(p, at),
                                            "requested alignment is not a positive power of 2");
                            } else if ((uint64_t)av > (UINT64_C(1) << 28)) {
                                parse_error(p, tok_loc(p, at),
                                            "requested alignment exceeds maximum supported alignment");
                            } else if ((uint32_t)av > attrs->align) {
                                attrs->align = (uint32_t)av;
                            }
                        }
                    } else if (16u > attrs->align) {
                        attrs->align = 16u;
                    }
                } else if (attrs != NULL && depth == 2 && attr_name_eq(at, "ext_vector_type")) {
                    if (match(p, TOK_LPAREN)) {
                        depth++;
                        int64_t nv = 0;
                        if (parse_const_int_expr(p, &nv)) {
                            if (nv <= 0) {
                                parse_error(p, tok_loc(p, at),
                                            "ext_vector_type element count must be positive");
                            } else {
                                attrs->vec_attr_kind = 1u;
                                attrs->vec_attr_val = (uint64_t)nv;
                                attrs->vec_attr_loc = tok_loc(p, at);
                            }
                        }
                    }
                } else if (attrs != NULL && depth == 2 && attr_name_eq(at, "vector_size")) {
                    if (match(p, TOK_LPAREN)) {
                        depth++;
                        int64_t bv = 0;
                        if (parse_const_int_expr(p, &bv)) {
                            if (bv <= 0) {
                                parse_error(p, tok_loc(p, at),
                                            "vector_size byte count must be positive");
                            } else {
                                attrs->vec_attr_kind = 2u;
                                attrs->vec_attr_val = (uint64_t)bv;
                                attrs->vec_attr_loc = tok_loc(p, at);
                            }
                        }
                    }
                } else if (attrs != NULL && depth == 2 && attr_name_eq(at, "weak")) {
                    attrs->is_weak = true;
                } else if (attrs != NULL && depth == 2 && attr_name_eq(at, "visibility")) {
                    if (match(p, TOK_LPAREN)) {
                        depth++;
                        const char *vstr = parse_attr_str_concat(p);
                        if (vstr != NULL) {
                            if (strcmp(vstr, "hidden") == 0 || strcmp(vstr, "internal") == 0) {
                                attrs->visibility = 2u;
                            } else if (strcmp(vstr, "protected") == 0) {
                                attrs->visibility = 3u;
                            } else if (strcmp(vstr, "default") == 0) {
                                attrs->visibility = 1u;
                            }
                        }
                    }
                } else if (attrs != NULL && depth == 2 && attr_name_eq(at, "noinline")) {
                    attrs->is_noinline = true;
                } else if (attrs != NULL && depth == 2 && attr_name_eq(at, "no_instrument_function")) {
                    attrs->is_no_instrument = true;
                } else if (attrs != NULL && depth == 2 && attr_name_eq(at, "lifetimebound")) {
                    if (p->safec_mode) {
                        attrs->sc.has_any = true;
                        attrs->sc.is_lifetime_bound = true;
                    }
                } else if (attrs != NULL && depth == 2 && attr_name_eq(at, "gnu_inline")) {
                    attrs->is_gnu_inline = true;
                } else if (attrs != NULL && depth == 2 && attr_name_eq(at, "unused")) {
                    attrs->is_unused = true;
                } else if (attrs != NULL && depth == 2 && attr_name_eq(at, "noreturn")) {
                    attrs->is_noreturn = true;
                } else if (attrs != NULL && depth == 2 && attr_name_eq(at, "constructor")) {
                    attrs->is_constructor = true;
                    attrs->ctor_priority = 65535u;
                    if (match(p, TOK_LPAREN)) {
                        depth++;
                        int64_t pv = 65535;
                        if (parse_const_int_expr(p, &pv)) {
                            if (pv < 0) { pv = 0; }
                            if (pv > 65535) { pv = 65535; }
                            attrs->ctor_priority = (uint32_t)pv;
                        }
                    }
                } else if (attrs != NULL && depth == 2 && attr_name_eq(at, "destructor")) {
                    attrs->is_destructor = true;
                    attrs->dtor_priority = 65535u;
                    if (match(p, TOK_LPAREN)) {
                        depth++;
                        int64_t pv = 65535;
                        if (parse_const_int_expr(p, &pv)) {
                            if (pv < 0) { pv = 0; }
                            if (pv > 65535) { pv = 65535; }
                            attrs->dtor_priority = (uint32_t)pv;
                        }
                    }
                } else if (attrs != NULL && depth == 2 && attr_name_eq(at, "packed")) {
                    attrs->is_packed = true;
                    if (p->safec_mode) {
                        attrs->sc.has_any = true;
                        attrs->sc.is_packed = true;
                    }
                } else if (attrs != NULL && depth == 2 && attr_name_eq(at, "transparent_union")) {
                    attrs->is_transparent_union = true;
                } else if (attrs != NULL && depth == 2 && attr_name_eq(at, "export_name")) {
                    if (match(p, TOK_LPAREN)) {
                        depth++;
                        const char *s1 = parse_attr_str_concat(p);
                        if (s1 == NULL || s1[0] == '\0') {
                            parse_error(p, tok_loc(p, at), "export_name attribute requires a non-empty string literal");
                        } else {
                            attrs->wasm_export_name = zeus_intern(p->interner, s1);
                        }
                    } else {
                        parse_error(p, tok_loc(p, at), "export_name attribute requires a string literal argument");
                    }
                } else if (attrs != NULL && depth == 2 && attr_name_eq(at, "import_module")) {
                    if (match(p, TOK_LPAREN)) {
                        depth++;
                        const char *s1 = parse_attr_str_concat(p);
                        if (s1 == NULL || s1[0] == '\0') {
                            parse_error(p, tok_loc(p, at), "import_module attribute requires a non-empty string literal");
                        } else {
                            attrs->wasm_import_module = zeus_intern(p->interner, s1);
                        }
                    } else {
                        parse_error(p, tok_loc(p, at), "import_module attribute requires a string literal argument");
                    }
                } else if (attrs != NULL && depth == 2 && attr_name_eq(at, "import_name")) {
                    if (match(p, TOK_LPAREN)) {
                        depth++;
                        const char *s1 = parse_attr_str_concat(p);
                        if (s1 == NULL || s1[0] == '\0') {
                            parse_error(p, tok_loc(p, at), "import_name attribute requires a non-empty string literal");
                        } else {
                            attrs->wasm_import_name = zeus_intern(p->interner, s1);
                        }
                    } else {
                        parse_error(p, tok_loc(p, at), "import_name attribute requires a string literal argument");
                    }
                } else if (p->safec_mode && attrs != NULL && depth == 2 &&
                           (attr_name_eq(at, "annotate") || attr_name_eq(at, "annotate_type"))) {
                    if (match(p, TOK_LPAREN)) {
                        depth++;
                        const char *s1 = parse_attr_str_concat(p);
                        const ZeusToken *s2 = NULL;
                        if (match(p, TOK_COMMA) && peek(p)->kind == TOK_STR_LIT) {
                            s2 = advance(p);
                        }
                        if (s1 != NULL) {
                            parse_safec_annotate_str(p, s1, s2, &attrs->sc);
                        }
                    }
                } else if (p->safec_mode && attrs != NULL && depth == 2 &&
                           (attr_name_eq(at, "counted_by") ||
                            attr_name_eq(at, "counted_by_or_null") ||
                            attr_name_eq(at, "sized_by") ||
                            attr_name_eq(at, "sized_by_or_null") ||
                            attr_name_eq(at, "ended_by"))) {
                    uint8_t bk = SC_BND_COUNTED_BY;
                    if (attr_name_eq(at, "counted_by_or_null")) { bk = SC_BND_COUNTED_BY_OR_NULL; }
                    else if (attr_name_eq(at, "sized_by")) { bk = SC_BND_SIZED_BY; }
                    else if (attr_name_eq(at, "sized_by_or_null")) { bk = SC_BND_SIZED_BY_OR_NULL; }
                    else if (attr_name_eq(at, "ended_by")) { bk = SC_BND_ENDED_BY; }
                    if (match(p, TOK_LPAREN)) {
                        ZeusSafeCExprItem *tmp = NULL;
                        capture_attr_expr_list(p, &tmp);
                        if (tmp != NULL) {
                            attrs->sc.has_any = true;
                            attrs->sc.bounds_kind = bk;
                            attrs->sc.bounds_tok_start = tmp->tok_start;
                            attrs->sc.bounds_tok_end = tmp->tok_end;
                            attrs->sc.bounds_loc = tok_loc(p, at);
                            if (bk == SC_BND_COUNTED_BY_OR_NULL || bk == SC_BND_SIZED_BY_OR_NULL) {
                                attrs->sc.nullability = SC_NULL_NULLABLE;
                            }
                        }
                    }
                } else if (p->safec_mode && attrs != NULL && depth == 2 && attr_name_eq(at, "null_terminated")) {
                    attrs->sc.has_any = true;
                    attrs->sc.bounds_kind = SC_BND_TERMINATED_BY;
                    attrs->sc.terminated_val = 0;
                    attrs->sc.is_null_terminated = true;
                } else if (p->safec_mode && attrs != NULL && depth == 2 && attr_name_eq(at, "safec_pre")) {
                    if (match(p, TOK_LPAREN)) {
                        attrs->sc.has_any = true;
                        capture_attr_expr_list(p, &attrs->sc.pre_conds);
                    }
                } else if (p->safec_mode && attrs != NULL && depth == 2 && attr_name_eq(at, "safec_post")) {
                    if (match(p, TOK_LPAREN)) {
                        attrs->sc.has_any = true;
                        capture_attr_expr_list(p, &attrs->sc.post_conds);
                    }
                } else if (p->safec_mode && attrs != NULL && depth == 2 && attr_name_eq(at, "safec_when")) {
                    if (match(p, TOK_LPAREN)) {
                        attrs->sc.has_any = true;
                        capture_attr_expr_list(p, &attrs->sc.when_vals);
                    }
                } else if (p->safec_mode && attrs != NULL && depth == 2 && attr_name_eq(at, "capability")) {
                    attrs->sc.has_any = true;
                    attrs->sc.is_capability = true;
                    if (match(p, TOK_LPAREN)) {
                        depth++;
                        if (peek(p)->kind == TOK_STR_LIT) {
                            attrs->sc.capability_name = advance(p)->text;
                        }
                    }
                } else if (p->safec_mode && attrs != NULL && depth == 2 && attr_name_eq(at, "guarded_by")) {
                    if (match(p, TOK_LPAREN)) {
                        attrs->sc.has_any = true;
                        attrs->sc.has_guarded_by = true;
                        attrs->sc.guarded_loc = tok_loc(p, at);
                        ZeusSafeCExprItem *tmp = NULL;
                        capture_attr_expr_list(p, &tmp);
                        if (tmp != NULL) {
                            attrs->sc.guarded_tok_start = tmp->tok_start;
                            attrs->sc.guarded_tok_end = tmp->tok_end;
                        }
                    }
                } else if (p->safec_mode && attrs != NULL && depth == 2 && attr_name_eq(at, "pt_guarded_by")) {
                    if (match(p, TOK_LPAREN)) {
                        attrs->sc.has_any = true;
                        attrs->sc.has_pt_guarded_by = true;
                        ZeusSafeCExprItem *tmp = NULL;
                        capture_attr_expr_list(p, &tmp);
                        if (tmp != NULL) {
                            attrs->sc.pt_guarded_tok_start = tmp->tok_start;
                            attrs->sc.pt_guarded_tok_end = tmp->tok_end;
                        }
                    }
                } else if (p->safec_mode && attrs != NULL && depth == 2 && attr_name_eq(at, "requires_capability")) {
                    if (match(p, TOK_LPAREN)) {
                        attrs->sc.has_any = true;
                        capture_attr_expr_list(p, &attrs->sc.requires_locks);
                    }
                } else if (p->safec_mode && attrs != NULL && depth == 2 && attr_name_eq(at, "acquire_capability")) {
                    if (match(p, TOK_LPAREN)) {
                        attrs->sc.has_any = true;
                        capture_attr_expr_list(p, &attrs->sc.acquires_locks);
                    }
                } else if (p->safec_mode && attrs != NULL && depth == 2 && attr_name_eq(at, "release_capability")) {
                    if (match(p, TOK_LPAREN)) {
                        attrs->sc.has_any = true;
                        capture_attr_expr_list(p, &attrs->sc.releases_locks);
                    }
                } else if (p->safec_mode && attrs != NULL && depth == 2 && attr_name_eq(at, "locks_excluded")) {
                    if (match(p, TOK_LPAREN)) {
                        attrs->sc.has_any = true;
                        capture_attr_expr_list(p, &attrs->sc.excludes_locks);
                    }
                } else if (p->safec_mode && attrs != NULL && depth == 2 && attr_name_eq(at, "acquired_before")) {
                    if (match(p, TOK_LPAREN)) {
                        attrs->sc.has_any = true;
                        capture_attr_expr_list(p, &attrs->sc.acquired_before_locks);
                    }
                } else if (p->safec_mode && attrs != NULL && depth == 2 && attr_name_eq(at, "acquired_after")) {
                    if (match(p, TOK_LPAREN)) {
                        attrs->sc.has_any = true;
                        capture_attr_expr_list(p, &attrs->sc.acquired_after_locks);
                    }
                } else if (p->safec_mode && attrs != NULL && depth == 2 && attr_name_eq(at, "safec_lock_rank")) {
                    if (match(p, TOK_LPAREN)) {
                        depth++;
                        int64_t rv = 0;
                        if (parse_const_int_expr(p, &rv)) {
                            attrs->sc.has_any = true;
                            attrs->sc.has_lock_rank = true;
                            attrs->sc.lock_rank = rv;
                        }
                    }
                } else if (p->safec_mode && attrs != NULL && depth == 2 && attr_name_eq(at, "malloc")) {
                    attrs->sc.has_any = true;
                    attrs->sc.is_malloc_attr = true;
                    if (match(p, TOK_LPAREN)) {
                        depth++;
                        if (peek(p)->kind == TOK_IDENT) {
                            attrs->sc.has_dealloc = true;
                            attrs->sc.dealloc_fn = advance(p)->text;
                            attrs->sc.dealloc_arg_idx = 1u;
                            if (match(p, TOK_COMMA) && peek(p)->kind == TOK_INT_LIT) {
                                attrs->sc.dealloc_arg_idx = (uint32_t)advance(p)->int_val;
                            }
                        }
                    }
                } else if (p->safec_mode && attrs != NULL && depth == 2 && attr_name_eq(at, "alloc_size")) {
                    attrs->sc.has_any = true;
                    attrs->sc.has_alloc_size = true;
                    if (match(p, TOK_LPAREN)) {
                        depth++;
                        if (peek(p)->kind == TOK_INT_LIT) {
                            attrs->sc.alloc_size_arg1 = (uint32_t)advance(p)->int_val;
                            if (match(p, TOK_COMMA) && peek(p)->kind == TOK_INT_LIT) {
                                attrs->sc.alloc_size_arg2 = (uint32_t)advance(p)->int_val;
                            }
                        }
                    }
                } else if (p->safec_mode && attrs != NULL && depth == 2 && attr_name_eq(at, "alloc_align")) {
                    attrs->sc.has_any = true;
                    attrs->sc.has_alloc_align = true;
                    if (match(p, TOK_LPAREN)) {
                        depth++;
                        if (peek(p)->kind == TOK_INT_LIT) {
                            attrs->sc.alloc_align_arg = (uint32_t)advance(p)->int_val;
                        }
                    }
                } else if (p->safec_mode && attrs != NULL && depth == 2 && attr_name_eq(at, "format")) {
                    attrs->sc.has_any = true;
                    attrs->sc.has_format = true;
                    if (match(p, TOK_LPAREN)) {
                        depth++;
                        if (peek(p)->kind == TOK_IDENT) {
                            const ZeusToken *fk = advance(p);
                            attrs->sc.format_is_scanf = attr_name_eq(fk, "scanf");
                        }
                        if (match(p, TOK_COMMA) && peek(p)->kind == TOK_INT_LIT) {
                            attrs->sc.format_str_idx = (uint32_t)advance(p)->int_val;
                        }
                        if (match(p, TOK_COMMA) && peek(p)->kind == TOK_INT_LIT) {
                            attrs->sc.format_va_idx = (uint32_t)advance(p)->int_val;
                        }
                    }
                } else if (p->safec_mode && attrs != NULL && depth == 2 && attr_name_eq(at, "callback")) {
                    attrs->sc.has_any = true;
                    attrs->sc.has_callback = true;
                    if (match(p, TOK_LPAREN)) {
                        depth++;
                        if (peek(p)->kind == TOK_INT_LIT) {
                            attrs->sc.callback_fn_idx = (uint32_t)advance(p)->int_val;
                        } else if (peek(p)->kind == TOK_IDENT) {
                            attrs->sc.callback_fn_name = advance(p)->text;
                        }
                        if (match(p, TOK_COMMA)) {
                            if (peek(p)->kind == TOK_INT_LIT) {
                                attrs->sc.callback_user_idx = (uint32_t)advance(p)->int_val;
                            } else if (peek(p)->kind == TOK_IDENT) {
                                attrs->sc.callback_user_name = advance(p)->text;
                            }
                        }
                    }
                } else if (p->safec_mode && attrs != NULL && depth == 2 && attr_name_eq(at, "pure")) {
                    attrs->sc.has_any = true;
                    attrs->sc.is_pure = true;
                } else if (p->safec_mode && attrs != NULL && depth == 2 &&
                           (at->kind == TOK_KW_CONST || attr_name_eq(at, "const"))) {
                    attrs->sc.has_any = true;
                    attrs->sc.is_const_fn = true;
                } else if (attrs != NULL && depth == 2 && attr_name_eq(at, "warn_unused_result")) {
                    attrs->is_warn_unused = true;
                    if (p->safec_mode) {
                        attrs->sc.has_any = true;
                        attrs->sc.is_warn_unused = true;
                    }
                } else if (p->safec_mode && attrs != NULL && depth == 2 && attr_name_eq(at, "unavailable")) {
                    attrs->sc.has_any = true;
                    attrs->sc.is_unavailable = true;
                    if (match(p, TOK_LPAREN)) {
                        depth++;
                        if (peek(p)->kind == TOK_STR_LIT) {
                            attrs->sc.unavailable_msg = advance(p)->text;
                        }
                    }
                } else if (p->safec_mode && attrs != NULL && depth == 2 && attr_name_eq(at, "deprecated")) {
                    attrs->sc.has_any = true;
                    attrs->sc.is_deprecated = true;
                    if (match(p, TOK_LPAREN)) {
                        depth++;
                        const char *dmsg = parse_attr_str_concat(p);
                        if (dmsg != NULL) {
                            attrs->sc.deprecated_msg = zeus_intern(p->interner, dmsg);
                        }
                    }
                } else if (p->safec_mode && attrs != NULL && depth == 2 && attr_name_eq(at, "no_sanitize")) {
                    attrs->sc.has_any = true;
                    attrs->sc.is_no_sanitize = true;
                } else if (p->safec_mode && attrs != NULL && depth == 2 && attr_name_eq(at, "no_stack_protector")) {
                    attrs->sc.has_any = true;
                    attrs->sc.is_no_stack_protector = true;
                } else if (p->safec_mode && attrs != NULL && depth == 2 && attr_name_eq(at, "section")) {
                    attrs->sc.has_any = true;
                    attrs->sc.has_section = true;
                } else if (p->safec_mode && attrs != NULL && depth == 2 &&
                           attr_name_eq(at, "require_explicit_initialization")) {
                    attrs->sc.has_any = true;
                    attrs->sc.is_must_init = true;
                } else if (attrs != NULL && depth == 2 && p->safec_mode &&
                           at->kind == TOK_IDENT &&
                           (attr_origin & (ZEUS_FILE_SYSTEM | ZEUS_FILE_LEGACY)) == 0u &&
                           !is_known_gnu_attr(at->text.ptr)) {
                    attrs->sc.has_any = true;
                    if (!attrs->sc.has_unknown_attr) {
                        attrs->sc.has_unknown_attr = true;
                        attrs->sc.unknown_attr_name = at->text;
                        attrs->sc.unknown_attr_loc = tok_loc(p, at);
                    }
                }
            }
            continue;
        }
        if (tok_is_ident_str(pt, "__declspec")) {
            (void)advance(p);
            if (!match(p, TOK_LPAREN)) { continue; }
            int depth = 1;
            while (peek(p)->kind != TOK_EOF && depth > 0) {
                const ZeusToken *at = advance(p);
                if (at->kind == TOK_LPAREN) {
                    depth++;
                } else if (at->kind == TOK_RPAREN) {
                    depth--;
                } else if (attrs != NULL && depth == 1 && tok_is_ident_str(at, "selectany")) {
                    attrs->is_weak = true;
                } else if (attrs != NULL && depth == 1 && tok_is_ident_str(at, "dllexport")) {
                    attrs->visibility = 1u;
                } else if (attrs != NULL && depth == 1 && tok_is_ident_str(at, "align")) {
                    if (match(p, TOK_LPAREN)) {
                        depth++;
                        int64_t av = 0;
                        if (parse_const_int_expr(p, &av) && av > 0 &&
                            zeus_is_pow2_u64((uint64_t)av) && (uint32_t)av > attrs->align) {
                            attrs->align = (uint32_t)av;
                        }
                    }
                }
            }
            continue;
        }
        if (tok_is_ident_str(pt, "__extension__") ||
            tok_is_ident_str(pt, "__cdecl") ||
            tok_is_ident_str(pt, "__stdcall") ||
            tok_is_ident_str(pt, "__fastcall") ||
            tok_is_ident_str(pt, "__thiscall") ||
            tok_is_ident_str(pt, "__unaligned") ||
            tok_is_ident_str(pt, "__w64") ||
            tok_is_ident_str(pt, "__ptr32") ||
            tok_is_ident_str(pt, "__ptr64")) {
            (void)advance(p);
            continue;
        }
        break;
    }
}

ZeusStr parse_optional_asm_label(Parser *p) {
    ZeusStr none = {NULL, 0u, 0u};
    skip_attributes(p);
    if (tok_is_ident_str(peek(p), "__asm__") || tok_is_ident_str(peek(p), "__asm") ||
        tok_is_ident_str(peek(p), "asm")) {
        (void)advance(p);
        if (match(p, TOK_LPAREN)) {
            if (peek(p)->kind == TOK_STR_LIT) {
                char tmp[512];
                size_t w = 0u;
                while (peek(p)->kind == TOK_STR_LIT) {
                    const ZeusToken *st = advance(p);
                    if (st->text.ptr != NULL && st->text.len > 0u) {
                        size_t avail = sizeof(tmp) - 1u - w;
                        size_t n = st->text.len < avail ? (size_t)st->text.len : avail;
                        memcpy(tmp + w, st->text.ptr, n);
                        w += n;
                    }
                }
                tmp[w] = '\0';
                const char *s = tmp;
                size_t n = w;
                if (n > 0u) {
                    if (p->target != NULL && p->target->has_leading_underscore &&
                        n > 1u && s[0] == '_') {
                        s++;
                        n--;
                    }
                    none = zeus_intern_n(p->interner, s, n);
                }
            }
            while (peek(p)->kind != TOK_EOF && peek(p)->kind != TOK_RPAREN) {
                (void)advance(p);
            }
            (void)match(p, TOK_RPAREN);
        }
    }
    return none;
}

bool parse_safec_bounds_quals_slow(Parser *p, ParsedSafeCAttrs *sc) {
    bool consumed = false;
    for (;;) {
        const ZeusToken *t = peek(p);
        if (t->kind != TOK_IDENT || t->text.ptr == NULL || t->text.ptr[0] != '_') {
            break;
        }
        uint8_t nq = SC_NULL_UNSPEC;
        if (is_nullability_qual_tok(t, &nq)) {
            (void)advance(p);
            if (sc != NULL && nq != SC_NULL_UNSPEC) {
                sc->has_any = true;
                sc->nullability = nq;
            }
            consumed = true;
        } else if (p->safec_mode && tok_is_ident_str(t, "_Owned")) {
            (void)advance(p);
            if (sc != NULL) {
                sc->has_any = true;
                sc->ptr_kind = SC_PTR_OWNED;
            }
            if (match(p, TOK_LPAREN)) {
                ZeusStr dtor = {NULL, 0u, 0u};
                int64_t sentinel = 0;
                if (peek(p)->kind == TOK_IDENT) {
                    dtor = advance(p)->text;
                }
                if (match(p, TOK_COMMA)) {
                    (void)parse_const_int_expr(p, &sentinel);
                }
                (void)expect(p, TOK_RPAREN, "')'");
                if (sc != NULL) {
                    sc->is_owned_handle = true;
                    sc->owned_by_fn = dtor;
                    sc->owned_sentinel = sentinel;
                }
            }
            consumed = true;
        } else if (tok_is_ident_str(t, "__single")) {
            (void)advance(p);
            if (sc != NULL) { sc->has_any = true; sc->bounds_kind = SC_BND_SINGLE; }
            consumed = true;
        } else if (tok_is_ident_str(t, "__bidi_indexable")) {
            (void)advance(p);
            if (sc != NULL) { sc->has_any = true; sc->bounds_kind = SC_BND_BIDI; }
            consumed = true;
        } else if (tok_is_ident_str(t, "__indexable")) {
            (void)advance(p);
            if (sc != NULL) { sc->has_any = true; sc->bounds_kind = SC_BND_INDEXABLE; }
            consumed = true;
        } else if (tok_is_ident_str(t, "__unsafe_indexable")) {
            (void)advance(p);
            if (sc != NULL) { sc->has_any = true; sc->bounds_kind = SC_BND_UNSAFE_INDEXABLE; }
            consumed = true;
        } else if (tok_is_ident_str(t, "__null_terminated")) {
            (void)advance(p);
            if (sc != NULL) {
                sc->has_any = true;
                sc->bounds_kind = SC_BND_TERMINATED_BY;
                sc->terminated_val = 0;
                sc->is_null_terminated = true;
            }
            consumed = true;
        } else if (tok_is_ident_str(t, "__counted_by") ||
                   tok_is_ident_str(t, "__counted_by_or_null") ||
                   tok_is_ident_str(t, "__sized_by") ||
                   tok_is_ident_str(t, "__sized_by_or_null") ||
                   tok_is_ident_str(t, "__ended_by") ||
                   tok_is_ident_str(t, "__terminated_by")) {
            ZeusSourceLoc bloc = tok_loc(p, t);
            uint8_t bk = SC_BND_COUNTED_BY;
            if (tok_is_ident_str(t, "__counted_by_or_null")) { bk = SC_BND_COUNTED_BY_OR_NULL; }
            else if (tok_is_ident_str(t, "__sized_by")) { bk = SC_BND_SIZED_BY; }
            else if (tok_is_ident_str(t, "__sized_by_or_null")) { bk = SC_BND_SIZED_BY_OR_NULL; }
            else if (tok_is_ident_str(t, "__ended_by")) { bk = SC_BND_ENDED_BY; }
            else if (tok_is_ident_str(t, "__terminated_by")) { bk = SC_BND_TERMINATED_BY; }
            (void)advance(p);
            if (match(p, TOK_LPAREN)) {
                uint32_t ts = (uint32_t)p->pos;
                int depth = 1;
                while (peek(p)->kind != TOK_EOF && depth > 0) {
                    ZeusTokenKind k = peek(p)->kind;
                    if (k == TOK_LPAREN) { depth++; }
                    else if (k == TOK_RPAREN) {
                        depth--;
                        if (depth == 0) { break; }
                    }
                    (void)advance(p);
                }
                uint32_t te = (uint32_t)p->pos;
                (void)match(p, TOK_RPAREN);
                if (sc != NULL) {
                    sc->has_any = true;
                    sc->bounds_kind = bk;
                    sc->bounds_tok_start = ts;
                    sc->bounds_tok_end = te;
                    sc->bounds_loc = bloc;
                    if (bk == SC_BND_COUNTED_BY_OR_NULL || bk == SC_BND_SIZED_BY_OR_NULL) {
                        sc->nullability = SC_NULL_NULLABLE;
                    }
                    if (bk == SC_BND_TERMINATED_BY) {
                        if (ts < te && p->tokens[ts].kind == TOK_INT_LIT) {
                            sc->terminated_val = (int64_t)p->tokens[ts].int_val;
                            if (sc->terminated_val == 0) { sc->is_null_terminated = true; }
                        }
                    }
                }
            }
            consumed = true;
        } else {
            break;
        }
    }
    return consumed;
}

ZeusExpr *safec_resolve_expr_range(Parser *p, uint32_t tok_start, uint32_t tok_end) {
    if (tok_start >= tok_end || tok_end > (uint32_t)p->count) { return NULL; }
    size_t saved_pos = p->pos;
    size_t saved_limit = p->token_limit;
    size_t saved_eff = p->eff_limit;
    p->pos = tok_start;
    p->token_limit = tok_end;
    p->eff_limit = tok_end;
    ZeusExpr *e = parse_expr(p);
    p->pos = saved_pos;
    p->token_limit = saved_limit;
    p->eff_limit = saved_eff;
    return e;
}

void safec_apply_attrs_to_type(Parser *p, ZeusType *ty, const ParsedSafeCAttrs *sc) {
    if (!p->safec_mode || ty == NULL || sc == NULL || !sc->has_any) { return; }
    ZeusSafeCTypeMeta *m = safec_ensure_type_meta(p->arena, ty);
    if (sc->ptr_kind != SC_PTR_DEFAULT) { m->ptr_kind = sc->ptr_kind; }
    if (sc->nullability != SC_NULL_UNSPEC) { m->nullability = sc->nullability; }
    if (sc->param_flow != SC_FLOW_NONE) { m->param_flow = sc->param_flow; }
    if (sc->bounds_kind != SC_BND_DEFAULT) {
        m->bounds_kind = sc->bounds_kind;
        m->bounds_tok_start = sc->bounds_tok_start;
        m->bounds_tok_end = sc->bounds_tok_end;
        m->bounds_loc = sc->bounds_loc;
        m->terminated_val = sc->terminated_val;
    }
    if (sc->is_noescape) { m->is_noescape = true; }
    if (sc->is_lifetime_bound) { m->is_lifetime_bound = true; }
    if (sc->is_inits) { m->is_inits = true; }
    if (sc->is_inits_on_zero) { m->is_inits_on_zero = true; }
    if (sc->is_consumes_on_nonnull) { m->is_consumes_on_nonnull = true; }
    if (sc->is_owned_handle) {
        m->is_owned_handle = true;
        m->owned_sentinel = sc->owned_sentinel;
    }
    if (sc->is_until_next_call) { m->is_until_next_call = true; }
    if (sc->is_zeroed) { m->is_zeroed = true; }
    if (sc->is_send) { m->is_send = true; }
    if (sc->is_view) { m->is_view = true; }
    if (sc->is_interface) { m->is_interface = true; m->is_view = true; }
    if (sc->is_private) { m->is_private = true; }
    if (sc->is_capability) { m->is_capability = true; m->capability_name = sc->capability_name; }
    if (sc->is_no_padding) { m->is_no_padding = true; }
    if (sc->is_must_init) { m->is_must_init = true; }
    if (sc->is_distinct) { m->is_distinct = true; }
    if (sc->is_packed) { m->is_packed = true; }
    if (sc->is_null_terminated) { m->is_null_terminated = true; }
    if (sc->owned_by_fn.ptr != NULL) { m->owned_by_fn = sc->owned_by_fn; }
    if (sc->pool_ref_name.ptr != NULL) { m->pool_ref_name = sc->pool_ref_name; }
    if (sc->tagged_by_field.ptr != NULL) { m->tagged_by_field = sc->tagged_by_field; }
}

void safec_apply_attrs_to_decl(Parser *p, ZeusSafeCDeclMeta **slot,
                                      const ParsedSafeCAttrs *sc, ZeusSourceLoc loc,
                                      uint8_t origin) {
    if (!p->safec_mode || sc == NULL || !sc->has_any) { return; }
    ZeusSafeCDeclMeta *m = safec_ensure_decl_meta(p->arena, slot);
    if (sc->is_unsafe) {
        m->is_unsafe = true;
        if (m->unsafe_region_id == UINT32_MAX) {
            m->unsafe_region_id = safec_add_unsafe_region(p, loc, "decl", origin);
        }
    }
    if (sc->no_bounds_checks) { m->no_bounds_checks = true; }
    if (sc->is_send) { m->is_send = true; }
    if (sc->is_zeroed) { m->is_zeroed = true; }
    if (sc->ptr_kind == SC_PTR_EMPTIES) { m->is_empties = true; }
    if (sc->ptr_kind == SC_PTR_RESETS_POOL) { m->is_resets_pool = true; }
    if (sc->is_noescape) { m->is_noescape = true; }
    if (sc->is_lifetime_bound) { m->is_lifetime_bound = true; }
    if (sc->is_inits) { m->is_inits = true; }
    if (sc->is_inits_on_zero) { m->is_inits_on_zero = true; }
    if (sc->has_lock_rank) {
        m->has_lock_rank = true;
        m->lock_rank = sc->lock_rank;
    }
    if (sc->is_until_next_call) { m->is_until_next_call = true; }
    if (sc->is_packed) { m->is_packed = true; }
    if (sc->is_no_padding) { m->is_no_padding = true; }
    if (sc->is_must_init) { m->is_must_init = true; }
    if (sc->is_deprecated) {
        m->is_deprecated = true;
        if (sc->deprecated_msg.ptr != NULL) { m->deprecated_msg = sc->deprecated_msg; }
    }
    if (sc->allow_deprecated) { m->allow_deprecated = true; }
    if (sc->has_section) { m->has_section = true; }
    if (sc->has_guarded_by) {
        m->has_guarded_by = true;
        m->guarded_by_tok_start = sc->guarded_tok_start;
        m->guarded_by_tok_end = sc->guarded_tok_end;
        m->guarded_by_loc = sc->guarded_loc;
    }
    if (sc->has_pt_guarded_by) {
        m->has_pt_guarded_by = true;
        m->pt_guarded_by_tok_start = sc->pt_guarded_tok_start;
        m->pt_guarded_by_tok_end = sc->pt_guarded_tok_end;
    }
    if (sc->acquired_before_locks != NULL) {
        ZeusSafeCExprItem **pp = &m->acquired_before_locks;
        while (*pp != NULL) { pp = &(*pp)->next; }
        *pp = sc->acquired_before_locks;
    }
    if (sc->acquired_after_locks != NULL) {
        ZeusSafeCExprItem **pp = &m->acquired_after_locks;
        while (*pp != NULL) { pp = &(*pp)->next; }
        *pp = sc->acquired_after_locks;
    }
    if (sc->when_vals != NULL) {
        m->has_when = true;
        m->when_vals = sc->when_vals;
    }
    if (sc->has_unknown_attr && !m->has_unknown_attr) {
        m->has_unknown_attr = true;
        m->unknown_attr_name = sc->unknown_attr_name;
        m->unknown_attr_loc = sc->unknown_attr_loc;
    }
}

void safec_apply_attrs_to_func(Parser *p, ZeusFunc *fn, const ParsedSafeCAttrs *sc,
                                      uint8_t origin) {
    if (!p->safec_mode || fn == NULL || sc == NULL || !sc->has_any) { return; }
    ZeusSafeCFuncMeta *m = safec_ensure_func_meta(p->decl_arena, fn);
    if (sc->is_unsafe) {
        m->is_unsafe = true;
        if (m->unsafe_region_id == UINT32_MAX) {
            m->unsafe_region_id = safec_add_unsafe_region(p, fn->loc, "function", origin);
        }
    }
    if (sc->bounds_proven) { m->bounds_proven = true; }
    if (sc->bounds_unproven) { m->bounds_unproven = true; }
    if (sc->no_bounds_checks) { m->no_bounds_checks = true; }
    if (sc->is_malloc_attr) { m->is_malloc_attr = true; }
    if (sc->has_dealloc) {
        m->has_dealloc = true;
        m->dealloc_fn = sc->dealloc_fn;
        m->dealloc_arg_idx = sc->dealloc_arg_idx;
    }
    if (sc->has_alloc_size) {
        m->has_alloc_size = true;
        m->alloc_size_arg1 = sc->alloc_size_arg1;
        m->alloc_size_arg2 = sc->alloc_size_arg2;
    }
    if (sc->has_alloc_align) {
        m->has_alloc_align = true;
        m->alloc_align_arg = sc->alloc_align_arg;
    }
    if (sc->has_format) {
        m->has_format = true;
        m->format_is_scanf = sc->format_is_scanf;
        m->format_str_idx = sc->format_str_idx;
        m->format_va_idx = sc->format_va_idx;
    }
    if (sc->has_callback) {
        m->has_callback = true;
        m->callback_fn_idx = sc->callback_fn_idx;
        m->callback_user_idx = sc->callback_user_idx;
        m->callback_fn_name = sc->callback_fn_name;
        m->callback_user_name = sc->callback_user_name;
    }
    if (sc->is_pure) { m->is_pure = true; }
    if (sc->is_const_fn) { m->is_const_fn = true; }
    if (sc->is_warn_unused) { m->is_warn_unused = true; }
    if (sc->is_unavailable) { m->is_unavailable = true; m->unavailable_msg = sc->unavailable_msg; }
    if (sc->is_deprecated) {
        m->is_deprecated = true;
        if (sc->deprecated_msg.ptr != NULL) { m->deprecated_msg = sc->deprecated_msg; }
    }
    if (sc->allow_deprecated) { m->allow_deprecated = true; }
    if (sc->is_no_recurse) { m->is_no_recurse = true; }
    if (sc->is_no_sanitize) { m->is_no_sanitize = true; }
    if (sc->is_no_stack_protector) { m->is_no_stack_protector = true; }
    if (sc->has_section) { m->has_section = true; }
    if (sc->pre_conds != NULL) {
        ZeusSafeCExprItem **pp = &m->pre_conds;
        while (*pp != NULL) { pp = &(*pp)->next; }
        *pp = sc->pre_conds;
    }
    if (sc->post_conds != NULL) {
        ZeusSafeCExprItem **pp = &m->post_conds;
        while (*pp != NULL) { pp = &(*pp)->next; }
        *pp = sc->post_conds;
    }
    if (sc->requires_locks != NULL) {
        ZeusSafeCExprItem **pp = &m->requires_locks;
        while (*pp != NULL) { pp = &(*pp)->next; }
        *pp = sc->requires_locks;
    }
    if (sc->acquires_locks != NULL) {
        ZeusSafeCExprItem **pp = &m->acquires_locks;
        while (*pp != NULL) { pp = &(*pp)->next; }
        *pp = sc->acquires_locks;
    }
    if (sc->releases_locks != NULL) {
        ZeusSafeCExprItem **pp = &m->releases_locks;
        while (*pp != NULL) { pp = &(*pp)->next; }
        *pp = sc->releases_locks;
    }
    if (sc->excludes_locks != NULL) {
        ZeusSafeCExprItem **pp = &m->excludes_locks;
        while (*pp != NULL) { pp = &(*pp)->next; }
        *pp = sc->excludes_locks;
    }
    if (sc->has_unknown_attr && !m->has_unknown_attr) {
        m->has_unknown_attr = true;
        m->unknown_attr_name = sc->unknown_attr_name;
        m->unknown_attr_loc = sc->unknown_attr_loc;
    }
}

static bool safec_bounds_expr_uses_non_member(const ZeusExpr *e) {
    if (e == NULL) { return false; }
    switch (e->kind) {
        case EXPR_VAR:
        case EXPR_GLOBAL:
            return true;
        case EXPR_UNARY:
            return safec_bounds_expr_uses_non_member(e->unary.operand);
        case EXPR_BINARY:
            return safec_bounds_expr_uses_non_member(e->binary.lhs) ||
                   safec_bounds_expr_uses_non_member(e->binary.rhs);
        case EXPR_CAST:
            return safec_bounds_expr_uses_non_member(e->cast.operand);
        case EXPR_TERNARY:
            return safec_bounds_expr_uses_non_member(e->ternary.cond) ||
                   safec_bounds_expr_uses_non_member(e->ternary.then_expr) ||
                   safec_bounds_expr_uses_non_member(e->ternary.else_expr);
        default:
            return false;
    }
}

static bool struct_fields_has_name_rec(const ZeusField *fields, ZeusStr name, uint32_t depth) {
    if (fields == NULL || name.ptr == NULL || depth > 16u) { return false; }
    for (const ZeusField *f = fields; f != NULL; f = f->next) {
        if (f->name.ptr != NULL) {
            if (f->name.ptr == name.ptr) { return true; }
        } else if (f->type != NULL && (f->type->kind == TY_STRUCT || f->type->kind == TY_UNION)) {
            if (struct_fields_has_name_rec(f->type->fields, name, depth + 1u)) { return true; }
        }
    }
    return false;
}

static void safec_resolve_struct_fields_rec(Parser *p, ZeusField *fields,
                                            const ZeusField *root_fields,
                                            bool defer_unresolved, uint32_t depth) {
    if (fields == NULL || depth > 16u) { return; }
    for (ZeusField *f = fields; f != NULL; f = f->next) {
        /* Recurse into anonymous nested struct/union members flattened into the enclosing struct */
        if (f->name.ptr == NULL && f->type != NULL &&
            (f->type->kind == TY_STRUCT || f->type->kind == TY_UNION) &&
            f->type->tag.ptr == NULL) {
            safec_resolve_struct_fields_rec(p, f->type->fields, root_fields,
                                            defer_unresolved, depth + 1u);
        }
        if (f->type != NULL && f->type->safec != NULL &&
            f->type->safec->bounds_tok_start < f->type->safec->bounds_tok_end &&
            f->type->safec->bounds_expr == NULL) {
            if (defer_unresolved) {
                /* Check whether any identifier token in the bounds expression is absent
                 * from this anonymous struct's own fields — if so, defer to enclosing struct. */
                bool needs_outer = false;
                for (uint32_t ti = f->type->safec->bounds_tok_start;
                     ti < f->type->safec->bounds_tok_end && ti < (uint32_t)p->count; ti++) {
                    if (p->tokens[ti].kind == TOK_IDENT &&
                        !struct_fields_has_name_rec(root_fields, p->tokens[ti].text, 0u)) {
                        needs_outer = true;
                        break;
                    }
                }
                if (needs_outer) {
                    continue;
                }
            }
            ZeusExpr *be = safec_resolve_expr_range(p, f->type->safec->bounds_tok_start,
                                                   f->type->safec->bounds_tok_end);
            f->type->safec->bounds_expr = be;
            if (be != NULL && be->kind == EXPR_MEMBER && be->member.field != NULL) {
                f->type->safec->bounds_ref_field = be->member.field;
            }
            uint8_t bk = f->type->safec->bounds_kind;
            if (bk == SC_BND_COUNTED_BY || bk == SC_BND_COUNTED_BY_OR_NULL ||
                bk == SC_BND_SIZED_BY || bk == SC_BND_SIZED_BY_OR_NULL ||
                bk == SC_BND_ENDED_BY) {
                bool bad_scope = (be == NULL) || safec_bounds_expr_uses_non_member(be) ||
                                 (bk == SC_BND_ENDED_BY &&
                                  (be->kind != EXPR_MEMBER || be->member.field == NULL));
                if (bad_scope) {
                    zeus_diag_emit(p->diags, ZEUS_DIAG_ERROR, f->type->safec->bounds_loc,
                                   "struct field bounds count/end must reference a field in the same struct (not an enclosing struct or external variable)");
                    p->had_error = true;
                }
            }
        }
        if (f->safec != NULL) {
            if (f->safec->has_guarded_by && f->safec->guarded_by_expr == NULL &&
                f->safec->guarded_by_tok_start < f->safec->guarded_by_tok_end) {
                f->safec->guarded_by_expr = safec_resolve_expr_range(
                    p, f->safec->guarded_by_tok_start, f->safec->guarded_by_tok_end);
                if (f->safec->guarded_by_expr != NULL &&
                    f->safec->guarded_by_expr->kind == EXPR_GLOBAL) {
                    f->safec->guarded_by_name = f->safec->guarded_by_expr->global->name;
                } else if (f->safec->guarded_by_tok_start < (uint32_t)p->count &&
                           p->tokens[f->safec->guarded_by_tok_start].kind == TOK_IDENT) {
                    f->safec->guarded_by_name = p->tokens[f->safec->guarded_by_tok_start].text;
                }
            }
            if (f->safec->has_pt_guarded_by && f->safec->pt_guarded_by_expr == NULL &&
                f->safec->pt_guarded_by_tok_start < f->safec->pt_guarded_by_tok_end) {
                f->safec->pt_guarded_by_expr = safec_resolve_expr_range(
                    p, f->safec->pt_guarded_by_tok_start, f->safec->pt_guarded_by_tok_end);
                if (f->safec->pt_guarded_by_expr != NULL &&
                    f->safec->pt_guarded_by_expr->kind == EXPR_GLOBAL) {
                    f->safec->pt_guarded_by_name = f->safec->pt_guarded_by_expr->global->name;
                } else if (f->safec->pt_guarded_by_tok_start < (uint32_t)p->count &&
                           p->tokens[f->safec->pt_guarded_by_tok_start].kind == TOK_IDENT) {
                    f->safec->pt_guarded_by_name = p->tokens[f->safec->pt_guarded_by_tok_start].text;
                }
            }
            if (f->safec->has_when) {
                for (ZeusSafeCExprItem *it = f->safec->when_vals; it != NULL; it = it->next) {
                    if (!it->has_const_val && it->tok_start < it->tok_end) {
                        ZeusExpr *we = safec_resolve_expr_range(p, it->tok_start, it->tok_end);
                        it->expr = we;
                        int64_t cv = 0;
                        if (we != NULL && zeus_eval_const_int(we, p->diags, &cv)) {
                            it->const_val = cv;
                            it->has_const_val = true;
                        }
                    }
                }
            }
        }
    }
}

void safec_resolve_struct_forward_refs(Parser *p, ZeusType *st, bool defer_unresolved) {
    if (!p->safec_mode || st == NULL) { return; }
    ZeusField *saved = p->resolve_struct_fields;
    p->resolve_struct_fields = st->fields;
    safec_resolve_struct_fields_rec(p, st->fields, st->fields, defer_unresolved, 0u);
    p->resolve_struct_fields = saved;
}

static void safec_resolve_expr_item_list(Parser *p, ZeusSafeCExprItem *head) {
    for (ZeusSafeCExprItem *it = head; it != NULL; it = it->next) {
        if (it->expr == NULL && it->tok_start < it->tok_end) {
            it->expr = safec_resolve_expr_range(p, it->tok_start, it->tok_end);
            if (it->tok_start < (uint32_t)p->count &&
                p->tokens[it->tok_start].kind == TOK_IDENT) {
                it->name = p->tokens[it->tok_start].text;
            }
        }
    }
}

void safec_resolve_func_forward_refs(Parser *p, ZeusFunc *fn, const ParamInfo *params,
                                            uint32_t param_count) {
    if (!p->safec_mode || fn == NULL) { return; }
    push_scope(p);
    for (uint32_t i = 0u; i < param_count; i++) {
        if (params != NULL && params[i].name.ptr != NULL) {
            ZeusVar *pv = ZEUS_ARENA_NEW(p->arena, ZeusVar);
            pv->name = params[i].name;
            pv->type = params[i].type;
            pv->loc = params[i].loc;
            pv->is_param = true;
            pv->param_idx = i;
            pv->id = i;
            ScopeVar *sv = ZEUS_ARENA_NEW(p->arena, ScopeVar);
            sv->var = pv;
            push_local_scope_var(p, sv, params[i].name);
        }
    }
    /* Resolve parameter bounds & _In_pool_of(p) references */
    for (uint32_t i = 0u; i < param_count; i++) {
        ZeusType *pt = (fn->type != NULL && i < fn->type->param_count) ? fn->type->param_types[i] : NULL;
        if (pt != NULL && pt->safec != NULL) {
            if (pt->safec->bounds_tok_start < pt->safec->bounds_tok_end &&
                pt->safec->bounds_expr == NULL) {
                ZeusExpr *be = safec_resolve_expr_range(p, pt->safec->bounds_tok_start,
                                                       pt->safec->bounds_tok_end);
                pt->safec->bounds_expr = be;
                if (be != NULL && be->kind == EXPR_VAR && be->var != NULL && be->var->is_param) {
                    pt->safec->bounds_ref_param = (int32_t)be->var->param_idx;
                }
            }
            if (pt->safec->ptr_kind == SC_PTR_IN_POOL_OF && pt->safec->pool_ref_name.ptr != NULL &&
                pt->safec->pool_ref_param < 0 && params != NULL) {
                for (uint32_t j = 0u; j < param_count; j++) {
                    if (params[j].name.ptr == pt->safec->pool_ref_name.ptr) {
                        pt->safec->pool_ref_param = (int32_t)j;
                        break;
                    }
                }
            }
        }
    }
    /* Resolve return type bounds & _In_pool_of(p) */
    if (fn->type != NULL && fn->type->ret != NULL && fn->type->ret->safec != NULL) {
        ZeusSafeCTypeMeta *rm = fn->type->ret->safec;
        if (rm->bounds_tok_start < rm->bounds_tok_end && rm->bounds_expr == NULL) {
            ZeusExpr *be = safec_resolve_expr_range(p, rm->bounds_tok_start, rm->bounds_tok_end);
            rm->bounds_expr = be;
            if (be != NULL && be->kind == EXPR_VAR && be->var != NULL && be->var->is_param) {
                rm->bounds_ref_param = (int32_t)be->var->param_idx;
            }
        }
        if (rm->ptr_kind == SC_PTR_IN_POOL_OF && rm->pool_ref_name.ptr != NULL &&
            rm->pool_ref_param < 0 && params != NULL) {
            for (uint32_t j = 0u; j < param_count; j++) {
                if (params[j].name.ptr == rm->pool_ref_name.ptr) {
                    rm->pool_ref_param = (int32_t)j;
                    break;
                }
            }
        }
    }
    /* Resolve _Pre, _Requires, _Acquires, _Releases, and callback(cb, user) param names */
    if (fn->safec != NULL) {
        if (fn->safec->has_callback && params != NULL) {
            if (fn->safec->callback_fn_idx == 0u && fn->safec->callback_fn_name.ptr != NULL) {
                for (uint32_t j = 0u; j < param_count; j++) {
                    if (params[j].name.ptr == fn->safec->callback_fn_name.ptr) {
                        fn->safec->callback_fn_idx = j + 1u;
                        break;
                    }
                }
            }
            if (fn->safec->callback_user_idx == 0u && fn->safec->callback_user_name.ptr != NULL) {
                for (uint32_t j = 0u; j < param_count; j++) {
                    if (params[j].name.ptr == fn->safec->callback_user_name.ptr) {
                        fn->safec->callback_user_idx = j + 1u;
                        break;
                    }
                }
            }
        }
        safec_resolve_expr_item_list(p, fn->safec->pre_conds);
        if (fn->safec->post_conds != NULL) {
            if (fn->type != NULL && fn->type->ret != NULL && fn->type->ret->kind != TY_VOID) {
                ZeusVar *rv = fn->safec->post_result_var;
                if (rv == NULL) {
                    rv = ZEUS_ARENA_NEW(p->decl_arena, ZeusVar);
                    rv->name = zeus_intern(p->interner, "_Result");
                    rv->type = fn->type->ret;
                    rv->loc = fn->loc;
                    rv->is_param = false;
                    rv->id = UINT32_MAX;
                    fn->safec->post_result_var = rv;
                }
                ScopeVar *rsv = ZEUS_ARENA_NEW(p->arena, ScopeVar);
                rsv->var = rv;
                push_local_scope_var(p, rsv, rv->name);
            }
            safec_resolve_expr_item_list(p, fn->safec->post_conds);
        }
        safec_resolve_expr_item_list(p, fn->safec->requires_locks);
        safec_resolve_expr_item_list(p, fn->safec->acquires_locks);
        safec_resolve_expr_item_list(p, fn->safec->releases_locks);
        safec_resolve_expr_item_list(p, fn->safec->excludes_locks);
    }
    pop_scope(p);
}

void safec_resolve_global_lock_orders(Parser *p) {
    if (!p->safec_mode) { return; }
    for (ZeusGlobal *g = p->global_head; g != NULL; g = g->next) {
        if (g->safec == NULL) { continue; }
        if (g->safec->acquired_before_locks != NULL) {
            safec_resolve_expr_item_list(p, g->safec->acquired_before_locks);
        }
        if (g->safec->acquired_after_locks != NULL) {
            safec_resolve_expr_item_list(p, g->safec->acquired_after_locks);
        }
    }
}

