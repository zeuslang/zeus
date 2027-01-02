#include "frontend/parser_internal.h"

const uint8_t zeus_tok_kind_len[128] = {
    [TOK_KW_AUTO] = 4u, [TOK_KW_BREAK] = 5u, [TOK_KW_CASE] = 4u, [TOK_KW_CHAR] = 4u,
    [TOK_KW_CONST] = 5u, [TOK_KW_CONTINUE] = 8u, [TOK_KW_DEFAULT] = 7u, [TOK_KW_DO] = 2u,
    [TOK_KW_DOUBLE] = 6u, [TOK_KW_ELSE] = 4u, [TOK_KW_ENUM] = 4u, [TOK_KW_EXTERN] = 6u,
    [TOK_KW_FLOAT] = 5u, [TOK_KW_FOR] = 3u, [TOK_KW_GOTO] = 4u, [TOK_KW_IF] = 2u,
    [TOK_KW_INLINE] = 6u, [TOK_KW_INT] = 3u, [TOK_KW_LONG] = 4u, [TOK_KW_REGISTER] = 8u,
    [TOK_KW_RESTRICT] = 8u, [TOK_KW_RETURN] = 6u, [TOK_KW_SHORT] = 5u, [TOK_KW_SIGNED] = 6u,
    [TOK_KW_SIZEOF] = 6u, [TOK_KW_STATIC] = 6u, [TOK_KW_STRUCT] = 6u, [TOK_KW_SWITCH] = 6u,
    [TOK_KW_TYPEDEF] = 7u, [TOK_KW_UNION] = 5u, [TOK_KW_UNSIGNED] = 8u, [TOK_KW_VOID] = 4u,
    [TOK_KW_VOLATILE] = 8u, [TOK_KW_WHILE] = 5u, [TOK_KW_ALIGNAS] = 8u, [TOK_KW_ALIGNOF] = 8u,
    [TOK_KW_ATOMIC] = 7u, [TOK_KW_BOOL] = 5u, [TOK_KW_GENERIC] = 8u, [TOK_KW_NORETURN] = 9u,
    [TOK_KW_STATIC_ASSERT] = 14u, [TOK_KW_THREAD_LOCAL] = 13u,
    [TOK_KW_TRUE] = 4u, [TOK_KW_FALSE] = 5u, [TOK_KW_NULLPTR] = 7u,
    [TOK_KW_TYPEOF] = 6u, [TOK_KW_TYPEOF_UNQUAL] = 13u, [TOK_KW_CONSTEXPR] = 9u,
    [TOK_LPAREN] = 1u, [TOK_RPAREN] = 1u, [TOK_LBRACKET] = 1u, [TOK_RBRACKET] = 1u,
    [TOK_LBRACE] = 1u, [TOK_RBRACE] = 1u, [TOK_COMMA] = 1u, [TOK_SEMI] = 1u,
    [TOK_COLON] = 1u, [TOK_QUESTION] = 1u, [TOK_DOT] = 1u, [TOK_ARROW] = 2u,
    [TOK_ELLIPSIS] = 3u,
    [TOK_PLUS] = 1u, [TOK_MINUS] = 1u, [TOK_STAR] = 1u, [TOK_SLASH] = 1u,
    [TOK_PERCENT] = 1u, [TOK_AMP] = 1u, [TOK_PIPE] = 1u, [TOK_CARET] = 1u,
    [TOK_TILDE] = 1u, [TOK_BANG] = 1u, [TOK_LT] = 1u, [TOK_GT] = 1u, [TOK_ASSIGN] = 1u,
    [TOK_INC] = 2u, [TOK_DEC] = 2u, [TOK_SHL] = 2u, [TOK_SHR] = 2u,
    [TOK_LE] = 2u, [TOK_GE] = 2u, [TOK_EQ] = 2u, [TOK_NE] = 2u,
    [TOK_LAND] = 2u, [TOK_LOR] = 2u,
    [TOK_PLUS_ASSIGN] = 2u, [TOK_MINUS_ASSIGN] = 2u, [TOK_STAR_ASSIGN] = 2u,
    [TOK_SLASH_ASSIGN] = 2u, [TOK_PERCENT_ASSIGN] = 2u, [TOK_AMP_ASSIGN] = 2u,
    [TOK_PIPE_ASSIGN] = 2u, [TOK_CARET_ASSIGN] = 2u, [TOK_SHL_ASSIGN] = 3u,
    [TOK_SHR_ASSIGN] = 3u, [TOK_HASH] = 1u, [TOK_HASHHASH] = 2u
};


static void *ptrmap_get(const PtrMap *m, ZeusStr name) {
    if (m->cap == 0u || name.ptr == NULL) {
        return NULL;
    }
    uint32_t mask = m->cap - 1u;
    uint32_t pos = name.hash & mask;
    while (m->slots[pos].key != NULL) {
        if (m->slots[pos].key == name.ptr) {
            return m->slots[pos].val;
        }
        pos = (pos + 1u) & mask;
    }
    return NULL;
}

void ptrmap_put(ZeusArena *arena, PtrMap *m, ZeusStr name, void *val) {
    if (name.ptr == NULL) {
        return;
    }
    if (m->cap == 0u || (m->count + 1u) * 2u >= m->cap) {
        uint32_t new_cap = m->cap != 0u ? m->cap * 2u : 128u;
        PtrMapEntry *ns = ZEUS_ARENA_NEW_ARRAY(arena, PtrMapEntry, new_cap);
        ZEUS_ASSERT(ns != NULL);
        uint32_t mask = new_cap - 1u;
        for (uint32_t i = 0u; i < m->cap; i++) {
            if (m->slots[i].key != NULL) {
                uint32_t pos = m->slots[i].hash & mask;
                while (ns[pos].key != NULL) {
                    pos = (pos + 1u) & mask;
                }
                ns[pos] = m->slots[i];
            }
        }
        m->slots = ns;
        m->cap = new_cap;
    }
    uint32_t mask = m->cap - 1u;
    uint32_t pos = name.hash & mask;
    while (m->slots[pos].key != NULL) {
        if (m->slots[pos].key == name.ptr) {
            m->slots[pos].val = val;
            return;
        }
        pos = (pos + 1u) & mask;
    }
    m->slots[pos].key = name.ptr;
    m->slots[pos].hash = name.hash;
    m->slots[pos].val = val;
    m->count++;
}


static void emit_macro_notes_for_loc(const Parser *p, ZeusSourceLoc loc) {
    if (p->tok_list == NULL || p->tok_list->trace_range_count == 0u || loc.line == 0u) {
        return;
    }
    uint32_t target_lc = zeus_pack_line_col(loc.line, loc.col);
    uint32_t best_idx = UINT32_MAX;
    size_t lo = (p->pos > 12u) ? (p->pos - 12u) : 0u;
    size_t hi = (p->pos + 2u < p->count) ? (p->pos + 2u) : p->count;
    for (size_t i = p->pos < p->count ? p->pos : (p->count > 0u ? p->count - 1u : 0u); ; ) {
        if (p->tokens[i].line_col == target_lc) {
            uint32_t tid = zeus_token_list_find_trace(p->tok_list, (uint32_t)i);
            if (tid != UINT32_MAX) { best_idx = tid; break; }
        }
        if (i == lo) { break; }
        i--;
    }
    if (best_idx == UINT32_MAX) {
        for (size_t i = p->pos; i < hi; i++) {
            if (p->tokens[i].line_col == target_lc) {
                uint32_t tid = zeus_token_list_find_trace(p->tok_list, (uint32_t)i);
                if (tid != UINT32_MAX) { best_idx = tid; break; }
            }
        }
    }
    uint32_t depth = 0u;
    for (uint32_t tid = best_idx;
         tid != UINT32_MAX && tid < p->tok_list->macro_trace_count && depth < 16u;
         depth++) {
        const ZeusMacroTrace *mt = &p->tok_list->macro_traces[tid];
        zeus_diag_emitf(p->diags, ZEUS_DIAG_NOTE, mt->def_loc,
                       "expanded from macro '%s'", mt->macro_name);
        tid = mt->parent;
    }
}

void parse_error(Parser *p, ZeusSourceLoc loc, const char *msg) {
    p->had_error = true;
    zeus_diag_emit(p->diags, ZEUS_DIAG_ERROR, loc, msg);
    emit_macro_notes_for_loc(p, loc);
}

bool expect_slow(Parser *p, const char *what) {
    ZeusSourceLoc loc = tok_loc(p, peek(p));
    p->had_error = true;
    zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, loc,
                   "expected %s, got '%s'", what, zeus_token_kind_name(peek(p)->kind));
    emit_macro_notes_for_loc(p, loc);
    return false;
}

bool enter_depth_slow(Parser *p) {
    parse_error(p, tok_loc(p, peek(p)), "maximum parser nesting depth exceeded");
    return false;
}


void push_scope(Parser *p) {
    Scope *sc = ZEUS_ARENA_NEW(p->arena, Scope);
    ZEUS_ASSERT(sc != NULL);
    sc->parent = p->cur_scope;
    p->cur_scope = sc;
}

void pop_scope(Parser *p) {
    ZEUS_ASSERT(p->cur_scope != NULL);
    Scope *sc = p->cur_scope;
    for (ScopeVar *sv = sc->vars; sv != NULL; sv = sv->next) {
        uint32_t b = sv->name_hash & (PARSER_LOCAL_BUCKETS - 1u);
        ZEUS_ASSERT(p->local_var_buckets[b] == sv);
        p->local_var_buckets[b] = sv->hash_next;
    }
    p->local_typedef_count -= sc->typedef_cnt;
    p->local_enum_count -= sc->enum_cnt;
    p->cur_scope = sc->parent;
}

ScopeVar *lookup_var_or_global(const Parser *p, ZeusStr name) {
    if (p->local_enum_count == 0u) {
        for (ScopeVar *sv = p->local_var_buckets[name.hash & (PARSER_LOCAL_BUCKETS - 1u)];
             sv != NULL; sv = sv->hash_next) {
            if (sv->name_ptr == name.ptr) {
                return sv;
            }
        }
        return (ScopeVar *)ptrmap_get(&p->global_var_map, name);
    }
    for (const Scope *sc = p->cur_scope; sc != NULL; sc = sc->parent) {
        if (sc == p->global_scope) {
            return (ScopeVar *)ptrmap_get(&p->global_var_map, name);
        }
        for (ScopeVar *sv = sc->vars; sv != NULL; sv = sv->next) {
            if (sv->name_ptr == name.ptr) {
                return sv;
            }
        }
        for (const ScopeEnum *en = sc->enums; en != NULL; en = en->next) {
            if (en->name.ptr == name.ptr) {
                return NULL; /* Shadowed by inner enum constant */
            }
        }
    }
    return NULL;
}

ZeusType *lookup_typedef(const Parser *p, ZeusStr name) {
    if (p->local_typedef_count == 0u) {
        ZeusType *gtd = (ZeusType *)ptrmap_get(&p->global_typedef_map, name);
        if (gtd == NULL) { return NULL; }
        /* Global typedef exists: O(1) check for local variable/func shadowing */
        for (const ScopeVar *sv = p->local_var_buckets[name.hash & (PARSER_LOCAL_BUCKETS - 1u)];
             sv != NULL; sv = sv->hash_next) {
            if (sv->name_ptr == name.ptr) { return NULL; }
        }
        if (p->local_enum_count != 0u) {
            for (const Scope *sc = p->cur_scope; sc != NULL && sc != p->global_scope; sc = sc->parent) {
                for (const ScopeEnum *en = sc->enums; en != NULL; en = en->next) {
                    if (en->name.ptr == name.ptr) { return NULL; }
                }
            }
        }
        return gtd;
    }
    for (const Scope *sc = p->cur_scope; sc != NULL; sc = sc->parent) {
        if (sc == p->global_scope) {
            return (ZeusType *)ptrmap_get(&p->global_typedef_map, name);
        }
        for (const ScopeTypedef *td = sc->typedefs; td != NULL; td = td->next) {
            if (td->name.ptr == name.ptr) {
                return td->type;
            }
        }
        /* Shadowed by a local variable, block-scope func decl, or enum constant? */
        for (const ScopeVar *sv = sc->vars; sv != NULL; sv = sv->next) {
            if (sv->name_ptr == name.ptr) {
                return NULL;
            }
        }
        for (const ScopeEnum *en = sc->enums; en != NULL; en = en->next) {
            if (en->name.ptr == name.ptr) {
                return NULL;
            }
        }
    }
    return NULL;
}

bool lookup_enum_const(const Parser *p, ZeusStr name, int64_t *out_val,
                              ZeusType **out_ty) {
    if (out_ty != NULL) { *out_ty = NULL; }
    if (p->local_enum_count == 0u) {
        const ScopeEnum *gen = (const ScopeEnum *)ptrmap_get(&p->global_enum_map, name);
        if (gen == NULL) { return false; }
        for (const ScopeVar *sv = p->local_var_buckets[name.hash & (PARSER_LOCAL_BUCKETS - 1u)];
             sv != NULL; sv = sv->hash_next) {
            if (sv->name_ptr == name.ptr && (sv->var != NULL || sv->global != NULL)) {
                return false;
            }
        }
        *out_val = gen->value;
        if (out_ty != NULL) { *out_ty = gen->type; }
        return true;
    }
    for (const Scope *sc = p->cur_scope; sc != NULL; sc = sc->parent) {
        if (sc == p->global_scope) {
            const ScopeEnum *en = (const ScopeEnum *)ptrmap_get(&p->global_enum_map, name);
            if (en != NULL) {
                *out_val = en->value;
                if (out_ty != NULL) { *out_ty = en->type; }
                return true;
            }
            return false;
        }
        for (const ScopeEnum *en = sc->enums; en != NULL; en = en->next) {
            if (en->name.ptr == name.ptr) {
                *out_val = en->value;
                if (out_ty != NULL) { *out_ty = en->type; }
                return true;
            }
        }
        for (const ScopeVar *sv = sc->vars; sv != NULL; sv = sv->next) {
            if ((sv->var != NULL && sv->var->name.ptr == name.ptr) ||
                (sv->global != NULL && sv->global->name.ptr == name.ptr)) {
                return false;
            }
        }
    }
    return false;
}

ZeusType *lookup_tag_cur_scope(const Parser *p, ZeusStr name) {
    if (p->cur_scope == p->global_scope) {
        return (ZeusType *)ptrmap_get(&p->global_tag_map, name);
    }
    for (const ScopeTag *tg = p->cur_scope->tags; tg != NULL; tg = tg->next) {
        if (tg->name.ptr == name.ptr) {
            return tg->type;
        }
    }
    return NULL;
}

ZeusType *lookup_tag(const Parser *p, ZeusStr name) {
    for (const Scope *sc = p->cur_scope; sc != NULL; sc = sc->parent) {
        if (sc == p->global_scope) {
            return (ZeusType *)ptrmap_get(&p->global_tag_map, name);
        }
        for (const ScopeTag *tg = sc->tags; tg != NULL; tg = tg->next) {
            if (tg->name.ptr == name.ptr) {
                return tg->type;
            }
        }
    }
    return NULL;
}

void define_tag(Parser *p, ZeusStr name, ZeusType *ty) {
    if (p->cur_scope == p->global_scope) {
        ptrmap_put(p->arena, &p->global_tag_map, name, ty);
        return;
    }
    ScopeTag *tg = ZEUS_ARENA_NEW(p->arena, ScopeTag);
    tg->name = name;
    tg->type = ty;
    tg->next = p->cur_scope->tags;
    p->cur_scope->tags = tg;
}


void define_typedef(Parser *p, ZeusStr name, ZeusType *ty, ZeusSourceLoc loc) {
    /* Apple x86_64 SDK <i386/_types.h> falls back to `typedef void *__darwin_va_list;`
     * when __GNUC__ is not defined; preserve the exact 24-byte SysV AMD64 va_list ABI. */
    if (p->cur_scope == p->global_scope && p->target->abi == ZEUS_ABI_X86_64_SYSV &&
        ty->kind == TY_PTR && name.ptr != NULL && strcmp(name.ptr, "__darwin_va_list") == 0) {
        ty = get_builtin_va_list_type(p);
    }
    /* MinGW winpthreads / Win32 define mutex typedefs as scalar/pointer rather than
     * a recognized struct tag; mark them as Safe C capabilities without mutating base types. */
    if (p->safec_mode && p->cur_scope == p->global_scope && name.ptr != NULL &&
        (strcmp(name.ptr, "pthread_mutex_t") == 0 ||
         strcmp(name.ptr, "pthread_rwlock_t") == 0 ||
         strcmp(name.ptr, "mtx_t") == 0 ||
         strcmp(name.ptr, "SRWLOCK") == 0 ||
         strcmp(name.ptr, "CRITICAL_SECTION") == 0)) {
        ty = clone_type(p->arena, ty);
        ZeusSafeCTypeMeta *m = safec_ensure_type_meta(p->arena, ty);
        m->is_capability = true;
    }
    if (p->cur_scope == p->global_scope) {
        if (ptrmap_get(&p->global_var_map, name) != NULL ||
            ptrmap_get(&p->global_enum_map, name) != NULL) {
            zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, loc,
                           "redefinition of '%s' as different kind of symbol", name.ptr);
            p->had_error = true;
            return;
        }
        ZeusType *existing = (ZeusType *)ptrmap_get(&p->global_typedef_map, name);
        if (existing != NULL) {
            if (!zeus_types_compatible(existing, ty)) {
                zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, loc,
                               "conflicting typedef redeclaration of '%s'", name.ptr);
                p->had_error = true;
            }
            return;
        }
        ptrmap_put(p->arena, &p->global_typedef_map, name, ty);
        if (p->record_type_decls) {
            ZeusTypeDecl *td = ZEUS_ARENA_NEW(p->decl_arena, ZeusTypeDecl);
            if (td != NULL) {
                td->name = name;
                td->type = ty;
                td->loc = loc;
                td->is_typedef = true;
                if (p->type_decl_tail == NULL) { p->type_decl_head = td; p->type_decl_tail = td; }
                else { p->type_decl_tail->next = td; p->type_decl_tail = td; }
            }
        }
        return;
    }
    for (const ScopeVar *sv = p->cur_scope->vars; sv != NULL; sv = sv->next) {
        if (sv->var != NULL && sv->var->name.ptr == name.ptr) {
            zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, loc,
                           "redefinition of '%s' as different kind of symbol", name.ptr);
            p->had_error = true;
            return;
        }
    }
    for (const ScopeEnum *en = p->cur_scope->enums; en != NULL; en = en->next) {
        if (en->name.ptr == name.ptr) {
            zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, loc,
                           "redefinition of '%s' as different kind of symbol", name.ptr);
            p->had_error = true;
            return;
        }
    }
    for (const ScopeTypedef *td = p->cur_scope->typedefs; td != NULL; td = td->next) {
        if (td->name.ptr == name.ptr) {
            /* C11 6.7p3 permits benign duplicate typedef redeclarations with same type */
            if (!zeus_types_compatible(td->type, ty)) {
                zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, loc,
                               "conflicting typedef redeclaration of '%s'", name.ptr);
                p->had_error = true;
            }
            return;
        }
    }
    ScopeTypedef *td = ZEUS_ARENA_NEW(p->arena, ScopeTypedef);
    td->name = name;
    td->type = ty;
    td->next = p->cur_scope->typedefs;
    p->cur_scope->typedefs = td;
    p->cur_scope->typedef_cnt++;
    p->local_typedef_count++;
}

void define_enum_const(Parser *p, ZeusStr name, int64_t val, ZeusType *ety,
                              ZeusSourceLoc loc) {
    if (p->cur_scope == p->global_scope) {
        if (ptrmap_get(&p->global_enum_map, name) != NULL ||
            ptrmap_get(&p->global_typedef_map, name) != NULL ||
            ptrmap_get(&p->global_var_map, name) != NULL) {
            zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, loc,
                           "redefinition of enumerator '%s'", name.ptr);
            p->had_error = true;
            return;
        }
        ScopeEnum *en = ZEUS_ARENA_NEW(p->arena, ScopeEnum);
        en->name = name;
        en->value = val;
        en->type = ety;
        ptrmap_put(p->arena, &p->global_enum_map, name, en);
        if (p->record_type_decls) {
            ZeusEnumConstDecl *ed = ZEUS_ARENA_NEW(p->decl_arena, ZeusEnumConstDecl);
            if (ed != NULL) {
                ed->name = name;
                ed->value = val;
                ed->loc = loc;
                if (p->enum_decl_tail == NULL) { p->enum_decl_head = ed; p->enum_decl_tail = ed; }
                else { p->enum_decl_tail->next = ed; p->enum_decl_tail = ed; }
            }
        }
        return;
    }
    for (const ScopeEnum *cur = p->cur_scope->enums; cur != NULL; cur = cur->next) {
        if (cur->name.ptr == name.ptr) {
            zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, loc,
                           "redefinition of enumerator '%s'", name.ptr);
            p->had_error = true;
            return;
        }
    }
    for (const ScopeTypedef *td = p->cur_scope->typedefs; td != NULL; td = td->next) {
        if (td->name.ptr == name.ptr) {
            zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, loc,
                           "redefinition of '%s' as different kind of symbol", name.ptr);
            p->had_error = true;
            return;
        }
    }
    for (const ScopeVar *sv = p->cur_scope->vars; sv != NULL; sv = sv->next) {
        if (sv->var != NULL && sv->var->name.ptr == name.ptr) {
            zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, loc,
                           "redefinition of '%s' as different kind of symbol", name.ptr);
            p->had_error = true;
            return;
        }
    }
    ScopeEnum *en = ZEUS_ARENA_NEW(p->arena, ScopeEnum);
    en->name = name;
    en->value = val;
    en->type = ety;
    en->next = p->cur_scope->enums;
    p->cur_scope->enums = en;
    p->cur_scope->enum_cnt++;
    p->local_enum_count++;
}

ZeusVar *declare_local_var(Parser *p, ZeusStr name, ZeusType *type, ZeusSourceLoc loc,
                                 bool is_param, uint32_t param_idx) {
    ZEUS_ASSERT(p->cur_scope != NULL && p->cur_func != NULL);
    for (const ScopeVar *sv = p->local_var_buckets[name.hash & (PARSER_LOCAL_BUCKETS - 1u)];
         sv != NULL && sv->scope == p->cur_scope; sv = sv->hash_next) {
        if (sv->var != NULL && sv->name_ptr == name.ptr) {
            zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, loc,
                           "redeclaration of local variable '%s'", name.ptr);
            p->had_error = true;
            return sv->var;
        }
    }
    if ((p->diags->warn_flags & ZEUS_WARN_SHADOW) != 0u && !is_param &&
        name.ptr != NULL && strncmp(name.ptr, "__", 2u) != 0) {
        for (const ScopeVar *sv = p->local_var_buckets[name.hash & (PARSER_LOCAL_BUCKETS - 1u)];
             sv != NULL; sv = sv->hash_next) {
            if (sv->scope != p->cur_scope && sv->var != NULL && sv->name_ptr == name.ptr) {
                if (zeus_diag_warnf(p->diags, ZEUS_WARN_SHADOW, "shadow", loc,
                                   "declaration of '%s' shadows a previous local", name.ptr)) {
                    zeus_diag_emit(p->diags, ZEUS_DIAG_NOTE, sv->var->loc, "shadowed declaration is here");
                }
                break;
            }
        }
    }
    for (const ScopeTypedef *td = p->cur_scope->typedefs; td != NULL; td = td->next) {
        if (td->name.ptr == name.ptr) {
            zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, loc,
                           "redefinition of '%s' as different kind of symbol", name.ptr);
            p->had_error = true;
            break;
        }
    }
    for (const ScopeEnum *en = p->cur_scope->enums; en != NULL; en = en->next) {
        if (en->name.ptr == name.ptr) {
            zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, loc,
                           "redefinition of '%s' as different kind of symbol", name.ptr);
            p->had_error = true;
            break;
        }
    }
    ZeusVar *var = ZEUS_ARENA_NEW(p->arena, ZeusVar);
    var->name = name;
    var->type = type;
    var->loc = loc;
    var->id = p->cur_func->local_count++;
    var->is_param = is_param;
    var->param_idx = param_idx;
    if (!is_param) {
        if (p->cur_func->locals_tail == NULL) {
            p->cur_func->locals_head = var;
            p->cur_func->locals_tail = var;
        } else {
            p->cur_func->locals_tail->next_local = var;
            p->cur_func->locals_tail = var;
        }
    }

    ScopeVar *sv = ZEUS_ARENA_NEW(p->arena, ScopeVar);
    sv->var = var;
    push_local_scope_var(p, sv, name);
    return var;
}


ZeusGlobal *add_global(Parser *p, ZeusStr name, ZeusType *type, ZeusSourceLoc loc,
                             bool is_static, bool is_extern, bool is_tls, bool register_in_scope) {
    if (p->stream_active && !p->stream_allow_globals) {
        p->stream_active = false;
    }
    ZeusArena *da = p->decl_arena;
    if (register_in_scope) {
        ScopeVar *existing_sv = (ScopeVar *)ptrmap_get(&p->global_var_map, name);
        if (existing_sv != NULL && existing_sv->global != NULL) {
            ZeusGlobal *g = existing_sv->global;
            if (g->is_tls != is_tls) {
                zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, loc,
                               "thread-local declaration of '%s' conflicts with previous declaration",
                               name.ptr);
                p->had_error = true;
            }
            if (!is_extern) {
                if (g->decl_loc.line == 0u) { g->decl_loc = g->loc; }
                g->loc = loc;
                g->is_extern = false;
                g->is_defined = true;
            }
            g->type = composite_type(p, g->type, type);
            return g;
        }
    }
    ZeusGlobal *g = ZEUS_ARENA_NEW(da, ZeusGlobal);
    g->name = name;
    g->type = type;
    g->loc = loc;
    g->decl_loc = loc;
    g->is_static = is_static;
    g->is_extern = is_extern;
    g->is_defined = !is_extern;
    g->is_tls = is_tls;

    if (p->global_tail == NULL) {
        p->global_head = g;
        p->global_tail = g;
    } else {
        p->global_tail->next = g;
        p->global_tail = g;
    }
    p->global_count++;

    if (register_in_scope) {
        ScopeVar *sv = ZEUS_ARENA_NEW(da, ScopeVar);
        sv->global = g;
        ptrmap_put(da, &p->global_var_map, name, sv);
    }
    return g;
}

static void register_compiler_builtins(Parser *p);

ZeusFunc *lookup_func(Parser *p, ZeusStr name) {
    if (!p->builtins_registered && name.ptr != NULL && name.len >= 2u &&
        name.ptr[0] == '_') {
        register_compiler_builtins(p);
    }
    return (ZeusFunc *)ptrmap_get(&p->func_map, name);
}

LabelRec *find_or_add_label(Parser *p, ZeusStr name, ZeusSourceLoc loc) {
    for (LabelRec *r = p->cur_labels; r != NULL; r = r->next) {
        if (r->name.ptr == name.ptr) {
            return r;
        }
    }
    LabelRec *r = ZEUS_ARENA_NEW(p->arena, LabelRec);
    r->name = name;
    r->loc = loc;
    r->next = p->cur_labels;
    p->cur_labels = r;
    return r;
}


static bool parse_top_level(Parser *p) {
    if (peek(p)->kind == TOK_PRAGMA_PACK) {
        apply_pragma_pack(p);
        return true;
    }
    if (peek(p)->kind == TOK_PRAGMA_SAFEC) {
        apply_pragma_safec(p);
        return true;
    }
    if (peek(p)->kind == TOK_PRAGMA_VIS) {
        apply_pragma_vis(p);
        return true;
    }
    if (match(p, TOK_SEMI)) {
        return true;
    }
    if (peek(p)->kind == TOK_KW_STATIC_ASSERT) {
        parse_static_assert(p);
        return true;
    }

    DeclSpec ds;
    if (!parse_decl_spec(p, &ds)) {
        return false;
    }

    if (match(p, TOK_SEMI)) {
        return true; /* struct/union/enum tag definition */
    }

    bool first_decl = true;
    for (;;) {
        ZeusSourceLoc dloc = tok_loc(p, peek(p));
        uint8_t dorigin = cur_token_origin(p, peek(p));
        ZeusStr name = {NULL, 0u, 0u};
        ParamInfo *params = NULL;
        uint32_t param_count = 0u;
        ParsedAttrs decl_attrs;
        init_parsed_attrs(p, &decl_attrs);
        decl_attrs.align = ds.alignas_val;
        decl_attrs.is_weak = ds.is_weak;
        decl_attrs.visibility = ds.visibility;
        decl_attrs.is_noinline = ds.is_noinline;
        decl_attrs.is_no_instrument = ds.is_no_instrument;
        decl_attrs.is_gnu_inline = ds.is_gnu_inline;
        decl_attrs.is_unused = ds.is_unused;
        decl_attrs.is_noreturn = ds.is_noreturn;
        decl_attrs.is_warn_unused = ds.is_warn_unused;
        decl_attrs.is_constructor = ds.is_constructor;
        decl_attrs.is_destructor = ds.is_destructor;
        decl_attrs.is_packed = ds.is_packed;
        decl_attrs.is_transparent_union = ds.is_transparent_union;
        decl_attrs.ctor_priority = ds.ctor_priority;
        decl_attrs.dtor_priority = ds.dtor_priority;
        decl_attrs.wasm_export_name = ds.wasm_export_name;
        decl_attrs.wasm_import_module = ds.wasm_import_module;
        decl_attrs.wasm_import_name = ds.wasm_import_name;
        if (p->safec_mode && ds.sc.has_any) {
            decl_attrs.sc = ds.sc;
        }
        ParsedAttrs *prev_decl_attrs = p->cur_decl_attrs;
        p->cur_decl_attrs = &decl_attrs;
        ZeusType *ty = parse_declarator(p, ds.type, &name, &params, &param_count, false);
        p->cur_decl_attrs = prev_decl_attrs;
        for (;;) {
            bool got = parse_safec_bounds_quals(p, p->safec_mode ? &decl_attrs.sc : NULL);
            size_t before = p->pos;
            parse_attributes_ext(p, &decl_attrs);
            if (!got && p->pos == before) { break; }
        }
        ZeusStr asm_name = parse_optional_asm_label(p);
        for (;;) {
            bool got = parse_safec_bounds_quals(p, p->safec_mode ? &decl_attrs.sc : NULL);
            size_t before = p->pos;
            parse_attributes_ext(p, &decl_attrs);
            if (!got && p->pos == before) { break; }
        }
        if (decl_attrs.visibility == 0u && p->cur_vis != 0u) {
            decl_attrs.visibility = p->cur_vis;
        }
        bool decl_weak = decl_attrs.is_weak;
        uint32_t decl_align = decl_attrs.align;

        if (decl_attrs.vec_attr_kind != 0u) {
            ty = make_vector_type(p, ty, decl_attrs.vec_attr_kind,
                                  decl_attrs.vec_attr_val, decl_attrs.vec_attr_loc);
        }
        if (decl_attrs.is_transparent_union && ty != NULL && ty->kind == TY_UNION &&
            !ty->is_transparent_union) {
            ty = clone_type(p->arena, ty);
            ty->is_transparent_union = true;
        }

        if (ds.has_alignas && ty->kind != TY_FUNC &&
            ds.alignas_explicit > 0u && ds.alignas_explicit < ty->align) {
            parse_error(p, dloc, "_Alignas alignment is less than minimum alignment");
        }
        if (decl_align > ty->align) {
            ty = clone_type(p->arena, ty);
            ty->align = decl_align;
            if (p->safec_mode && ds.is_typedef) {
                ZeusSafeCTypeMeta *tm = safec_clone_type_meta(p->arena, ty);
                tm->is_aligned_typedef = true;
                safec_add_notice(p, dloc, name, 4u, dorigin);
            }
        }
        if (p->safec_mode && decl_attrs.sc.has_any && ty != NULL) {
            bool ptr_type_sc = (ty->kind == TY_PTR &&
                                (decl_attrs.sc.bounds_kind != SC_BND_DEFAULT ||
                                 decl_attrs.sc.ptr_kind != SC_PTR_DEFAULT ||
                                 decl_attrs.sc.nullability != SC_NULL_UNSPEC ||
                                 decl_attrs.sc.param_flow != SC_FLOW_NONE ||
                                 decl_attrs.sc.is_send || decl_attrs.sc.is_zeroed ||
                                 decl_attrs.sc.is_until_next_call || decl_attrs.sc.is_noescape ||
                                 decl_attrs.sc.is_null_terminated));
            bool typedef_type_sc = (ds.is_typedef &&
                                    (decl_attrs.sc.is_no_padding ||
                                     decl_attrs.sc.is_must_init ||
                                     decl_attrs.sc.is_distinct ||
                                     decl_attrs.sc.is_view ||
                                     decl_attrs.sc.is_interface ||
                                     decl_attrs.sc.is_private));
            if (ptr_type_sc || typedef_type_sc) {
                ty = clone_type(p->arena, ty);
                (void)safec_clone_type_meta(p->arena, ty);
                safec_apply_attrs_to_type(p, ty, &decl_attrs.sc);
                if (ds.is_typedef && decl_attrs.sc.is_distinct && name.ptr != NULL &&
                    ty->safec != NULL) {
                    ty->safec->is_distinct = true;
                    ty->safec->distinct_id = ++p->next_distinct_id;
                    ty->safec->distinct_name = name;
                }
            }
        }

        if (ds.is_typedef) {
            if (name.ptr != NULL) {
                define_typedef(p, name, ty, dloc);
            }
        } else if (ty->kind == TY_FUNC) {
            if (ds.is_constexpr) {
                parse_error(p, dloc, "'constexpr' cannot be applied to functions");
            }
            if (is_auto_inferred_type(p, ds.type)) {
                parse_error(p, dloc, "'auto' cannot be combined with a function declarator");
            }
            if (ds.is_tls) {
                parse_error(p, dloc, "_Thread_local is not allowed on functions");
            }
            if (ds.has_alignas) {
                parse_error(p, dloc, "_Alignas cannot be applied to functions");
            }
            if (p->safec_mode && decl_attrs.sc.has_any && ty->ret != NULL &&
                ty->ret->kind == TY_PTR &&
                (decl_attrs.sc.bounds_kind != SC_BND_DEFAULT ||
                 decl_attrs.sc.ptr_kind != SC_PTR_DEFAULT ||
                 decl_attrs.sc.nullability != SC_NULL_UNSPEC ||
                 decl_attrs.sc.is_until_next_call || decl_attrs.sc.is_zeroed)) {
                ty->ret = clone_type(p->arena, ty->ret);
                (void)safec_clone_type_meta(p->arena, ty->ret);
                safec_apply_attrs_to_type(p, ty->ret, &decl_attrs.sc);
            }
            ZeusFunc *fn = lookup_func(p, name);
            if (fn == NULL) {
                fn = ZEUS_ARENA_NEW(p->arena, ZeusFunc);
                fn->id = p->func_count;
                fn->name = name;
                fn->asm_name = asm_name;
                fn->type = ty;
                fn->loc = dloc;
                fn->origin_flags = dorigin;
                fn->is_static = ds.is_static;
                fn->is_extern = ds.is_extern;
                fn->is_inline = ds.is_inline;
                fn->has_ext_decl = (!ds.is_static && !decl_attrs.is_gnu_inline &&
                                    ((dorigin & ZEUS_FILE_SYSTEM) == 0u) &&
                                    (!ds.is_inline || ds.is_extern));
                fn->is_noreturn = decl_attrs.is_noreturn;
                fn->is_warn_unused = decl_attrs.is_warn_unused;
                fn->is_weak = decl_weak;
                fn->visibility = decl_attrs.visibility;
                fn->is_noinline = decl_attrs.is_noinline;
                fn->is_no_instrument = decl_attrs.is_no_instrument;
                fn->is_unused = decl_attrs.is_unused;
                fn->is_constructor = decl_attrs.is_constructor;
                fn->is_destructor = decl_attrs.is_destructor;
                fn->ctor_priority = decl_attrs.ctor_priority;
                fn->dtor_priority = decl_attrs.dtor_priority;
                fn->wasm_export_name = decl_attrs.wasm_export_name;
                fn->wasm_import_module = decl_attrs.wasm_import_module;
                fn->wasm_import_name = decl_attrs.wasm_import_name;
                if (p->safec_mode && decl_attrs.sc.has_any) {
                    safec_apply_attrs_to_func(p, fn, &decl_attrs.sc, dorigin);
                }
                if (p->safec_mode) {
                    safec_resolve_func_forward_refs(p, fn, params, param_count);
                }
                if (p->func_tail == NULL) { p->func_head = fn; p->func_tail = fn; }
                else { p->func_tail->next = fn; p->func_tail = fn; }
                p->func_count++;
                ptrmap_put(p->arena, &p->func_map, name, fn);
            } else {
                if (ds.is_static && !fn->is_static && !ds.is_inline) {
                    zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, dloc,
                                   "static declaration of '%s' follows non-static declaration",
                                   name.ptr);
                    p->had_error = true;
                }
                if (fn->type != NULL) {
                    const ZeusType *fr = fn->type->ret;
                    const ZeusType *tr = ty->ret;
                    bool ret_ok = (fr == tr);
                    if (!ret_ok && fr != NULL && tr != NULL) {
                        ZeusType r1 = *fr;
                        ZeusType r2 = *tr;
                        r1.is_const = r1.is_volatile = r1.is_restrict = r1.is_atomic = false;
                        r2.is_const = r2.is_volatile = r2.is_restrict = r2.is_atomic = false;
                        ret_ok = zeus_types_compatible(&r1, &r2);
                    }
                    bool params_ok = true;
                    if (!fn->type->is_unspecified_params && !ty->is_unspecified_params) {
                        params_ok = (fn->type->param_count == ty->param_count &&
                                     fn->type->is_variadic == ty->is_variadic);
                        if (params_ok && fn->type->param_types != NULL && ty->param_types != NULL) {
                            for (uint32_t pi = 0u; pi < ty->param_count; pi++) {
                                const ZeusType *fp = fn->type->param_types[pi];
                                const ZeusType *tp = ty->param_types[pi];
                                if (fp == tp) { continue; }
                                if (fp == NULL || tp == NULL) {
                                    params_ok = false;
                                    break;
                                }
                                ZeusType p1 = *fp;
                                ZeusType p2 = *tp;
                                p1.is_const = p1.is_volatile = p1.is_restrict = p1.is_atomic = false;
                                p2.is_const = p2.is_volatile = p2.is_restrict = p2.is_atomic = false;
                                if (!zeus_types_compatible(&p1, &p2)) {
                                    params_ok = false;
                                    break;
                                }
                            }
                        }
                    }
                    if (!ret_ok || !params_ok) {
                        zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, dloc,
                                       "conflicting types for '%s'", name.ptr);
                        p->had_error = true;
                    }
                }
                /* Check Safe C redeclaration promise consistency (skip in types overlays / system headers) */
                if (p->safec_mode && (dorigin & (ZEUS_FILE_TYPES | ZEUS_FILE_SYSTEM | ZEUS_FILE_LEGACY)) == 0u &&
                    (fn->origin_flags & ZEUS_FILE_SYSTEM) == 0u) {
                    bool prev_noreturn = fn->is_noreturn;
                    bool prev_pure = fn->safec != NULL && fn->safec->is_pure;
                    bool prev_const = fn->safec != NULL && fn->safec->is_const_fn;
                    bool prev_malloc = fn->safec != NULL && fn->safec->is_malloc_attr;
                    bool prev_alloc_sz = fn->safec != NULL && fn->safec->has_alloc_size;
                    bool prev_has_pre = fn->safec != NULL && fn->safec->pre_conds != NULL;
                    bool prev_has_post = fn->safec != NULL && fn->safec->post_conds != NULL;
                    bool prev_has_lock = fn->safec != NULL &&
                                         (fn->safec->requires_locks != NULL ||
                                          fn->safec->acquires_locks != NULL ||
                                          fn->safec->releases_locks != NULL ||
                                          fn->safec->excludes_locks != NULL);
                    bool new_has_lock = (decl_attrs.sc.requires_locks != NULL ||
                                         decl_attrs.sc.acquires_locks != NULL ||
                                         decl_attrs.sc.releases_locks != NULL ||
                                         decl_attrs.sc.excludes_locks != NULL);
                    bool prev_has_excl = fn->safec != NULL && fn->safec->excludes_locks != NULL;
                    bool new_has_excl = (decl_attrs.sc.excludes_locks != NULL);
                    bool new_has_pre = (decl_attrs.sc.pre_conds != NULL);
                    bool new_has_post = (decl_attrs.sc.post_conds != NULL);
                    /* Check promise additions/changes on redeclarations */
                    if ((decl_attrs.is_noreturn && !prev_noreturn) ||
                        (decl_attrs.sc.is_pure && !prev_pure) ||
                        (decl_attrs.sc.is_const_fn && !prev_const) ||
                        (decl_attrs.sc.is_malloc_attr && !prev_malloc)) {
                        ZeusSafeCFuncMeta *fm = safec_ensure_func_meta(p->decl_arena, fn);
                        fm->redecl_promise_mismatch = true;
                        fm->redecl_mismatch_loc = dloc;
                    }
                    if (decl_attrs.sc.has_alloc_size != prev_alloc_sz &&
                        (decl_attrs.sc.has_alloc_size || (peek(p)->kind != TOK_LBRACE && prev_alloc_sz))) {
                        ZeusSafeCFuncMeta *fm = safec_ensure_func_meta(p->decl_arena, fn);
                        fm->redecl_alloc_size_mismatch = true;
                        fm->redecl_mismatch_loc = dloc;
                    }
                    if ((new_has_lock && !prev_has_lock) || (new_has_excl && !prev_has_excl)) {
                        ZeusSafeCFuncMeta *fm = safec_ensure_func_meta(p->decl_arena, fn);
                        fm->redecl_lock_mismatch = true;
                        fm->redecl_mismatch_loc = dloc;
                    }
                    if (new_has_pre && !prev_has_pre) {
                        ZeusSafeCFuncMeta *fm = safec_ensure_func_meta(p->decl_arena, fn);
                        fm->redecl_pre_mismatch = true;
                        fm->redecl_mismatch_loc = dloc;
                    }
                    if (new_has_post && !prev_has_post) {
                        ZeusSafeCFuncMeta *fm = safec_ensure_func_meta(p->decl_arena, fn);
                        fm->redecl_post_mismatch = true;
                        fm->redecl_mismatch_loc = dloc;
                    }
                }
                /* Preserve prior Safe C metadata on parameters/return if new decl omits them (e.g. def after types overlay) */
                if (p->safec_mode && fn->type != NULL && ty != NULL) {
                    if (ty->ret != NULL && ty->ret->safec == NULL &&
                        fn->type->ret != NULL && fn->type->ret->safec != NULL) {
                        ty->ret = clone_type(p->arena, ty->ret);
                        ty->ret->safec = fn->type->ret->safec;
                    }
                    if (fn->type->param_count == ty->param_count) {
                        for (uint32_t pi = 0u; pi < ty->param_count; pi++) {
                            if (ty->param_types[pi] != NULL && ty->param_types[pi]->safec == NULL &&
                                fn->type->param_types[pi] != NULL && fn->type->param_types[pi]->safec != NULL) {
                                ty->param_types[pi] = clone_type(p->arena, ty->param_types[pi]);
                                ty->param_types[pi]->safec = fn->type->param_types[pi]->safec;
                            }
                        }
                    }
                }
                fn->type = ty;
                if (dorigin == ZEUS_FILE_USER) { fn->origin_flags = dorigin; }
                else if ((dorigin & ZEUS_FILE_TYPES) != 0u) { fn->origin_flags |= ZEUS_FILE_TYPES; }
                if (!ds.is_static && !decl_attrs.is_gnu_inline &&
                    ((dorigin & ZEUS_FILE_SYSTEM) == 0u) &&
                    (!ds.is_inline || ds.is_extern)) {
                    if (!fn->is_static || fn->is_tu_local_inline) {
                        fn->has_ext_decl = true;
                    }
                    if (fn->is_defined && fn->is_inline && fn->is_tu_local_inline) {
                        fn->is_static = false;
                        fn->is_tu_local_inline = false;
                    }
                }
                if (decl_attrs.is_noreturn) { fn->is_noreturn = true; }
                if (decl_attrs.is_warn_unused) { fn->is_warn_unused = true; }
                if (decl_weak) { fn->is_weak = true; }
                if (decl_attrs.visibility != 0u) { fn->visibility = decl_attrs.visibility; }
                if (decl_attrs.is_noinline) { fn->is_noinline = true; }
                if (decl_attrs.is_no_instrument) { fn->is_no_instrument = true; }
                if (decl_attrs.is_unused) { fn->is_unused = true; }
                if (decl_attrs.is_constructor) {
                    fn->is_constructor = true;
                    fn->ctor_priority = decl_attrs.ctor_priority;
                }
                if (decl_attrs.is_destructor) {
                    fn->is_destructor = true;
                    fn->dtor_priority = decl_attrs.dtor_priority;
                }
                if (decl_attrs.wasm_export_name.ptr != NULL) {
                    fn->wasm_export_name = decl_attrs.wasm_export_name;
                }
                if (decl_attrs.wasm_import_module.ptr != NULL) {
                    fn->wasm_import_module = decl_attrs.wasm_import_module;
                }
                if (decl_attrs.wasm_import_name.ptr != NULL) {
                    fn->wasm_import_name = decl_attrs.wasm_import_name;
                }
                if (asm_name.ptr != NULL) { fn->asm_name = asm_name; }
                if (p->safec_mode && decl_attrs.sc.has_any) {
                    safec_apply_attrs_to_func(p, fn, &decl_attrs.sc, dorigin);
                }
                if (p->safec_mode) {
                    safec_resolve_func_forward_refs(p, fn, params, param_count);
                }
            }
            if (!(first_decl && peek(p)->kind == TOK_LBRACE) && ty != NULL &&
                !ty->is_unspecified_params) {
                fn->has_prototype = true;
            }

            if (first_decl && peek(p)->kind == TOK_LBRACE) {
                if (fn->is_defined) {
                    if (ds.is_static && ds.is_inline &&
                        (dorigin & ZEUS_FILE_SYSTEM) != 0u &&
                        (fn->origin_flags & ZEUS_FILE_SYSTEM) != 0u) {
                        /* Some OS SDK headers (e.g. macOS x86_64 <libkern/_OSByteOrder.h> and
                         * <libkern/machine/OSByteOrder.h> under !__GNUC__) duplicate identical
                         * static inline helpers across two system headers. Keep the first body. */
                        int bdepth = 0;
                        do {
                            const ZeusToken *bt = advance(p);
                            if (bt->kind == TOK_LBRACE) { bdepth++; }
                            else if (bt->kind == TOK_RBRACE) { bdepth--; }
                            else if (bt->kind == TOK_EOF) { break; }
                        } while (bdepth > 0);
                        return true;
                    }
                    zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, dloc,
                                   "redefinition of function '%s'", name.ptr);
                    p->had_error = true;
                }
                if (fn->decl_loc.line == 0u) { fn->decl_loc = fn->loc; }
                fn->loc = dloc;
                fn->is_defined = true;
                fn->origin_flags = dorigin;
                /* C11 6.7.4p7: pure `inline` (without `static` and with no non-inline/`extern`
                 * file-scope declaration in this TU), GNU `gnu_inline`, and system-header
                 * `__header_inline` use TU-local linkage; otherwise emit an external symbol. */
                if (ds.is_inline) {
                    if (ds.is_static || fn->is_static || decl_attrs.is_gnu_inline ||
                        ((dorigin & ZEUS_FILE_SYSTEM) != 0u)) {
                        fn->is_static = true;
                    } else if (!fn->has_ext_decl) {
                        fn->is_static = true;
                        fn->is_tu_local_inline = true;
                    }
                }
                if (ds.is_inline && !fn->is_static) {
                    fn->is_inline = false;
                }
                if (!fn->is_static && !fn->has_prototype &&
                    (dorigin & ZEUS_FILE_SYSTEM) == 0u &&
                    fn->name.ptr != NULL && strcmp(fn->name.ptr, "main") != 0) {
                    (void)zeus_diag_warnf(p->diags, ZEUS_WARN_MISSING_PROTOTYPES,
                                         "missing-prototypes", dloc,
                                         "no previous prototype for function '%s'",
                                         fn->name.ptr);
                }
                fn->is_extern = false;
                fn->param_count = param_count;
                fn->local_count = 0u;
                fn->locals_head = NULL;
                fn->locals_tail = NULL;

                ZeusArena *saved_arena = p->arena;
                ZeusGlobal *saved_gtail = p->global_tail;
                uint32_t saved_gcnt = p->global_count;
                bool use_body_arena = p->stream_active && p->body_arena != NULL &&
                                      !fn->is_inline &&
                                      ((fn->origin_flags & ZEUS_FILE_SYSTEM) == 0u) &&
                                      (p->stream_allow_globals ||
                                       (!fn->is_static && !fn->is_constructor && !fn->is_destructor));
                if (use_body_arena) {
                    p->arena = p->body_arena;
                }

                fn->params = param_count > 0u
                                 ? ZEUS_ARENA_NEW_ARRAY(p->arena, ZeusVar *, param_count)
                                 : NULL;

                p->cur_func = fn;
                p->cur_labels = NULL;
                push_scope(p);
                for (uint32_t i = 0u; i < param_count; i++) {
                    ZeusStr pname = params[i].name;
                    if (pname.ptr != NULL) {
                        for (uint32_t j = 0u; j < i; j++) {
                            if (params[j].name.ptr == pname.ptr) {
                                zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, params[i].loc,
                                               "redefinition of parameter '%s'", pname.ptr);
                                p->had_error = true;
                                break;
                            }
                        }
                    } else {
                        char anon[32];
                        (void)snprintf(anon, sizeof(anon), "__arg%u", i);
                        pname = zeus_intern(p->interner, anon);
                    }
                    ZeusType *pt = refresh_tag_type(params[i].type);
                    if (pt->is_incomplete || pt->kind == TY_VOID) {
                        parse_error(p, params[i].loc, "parameter has incomplete type");
                    }
                    fn->params[i] = declare_local_var(p, pname, pt, params[i].loc,
                                                      true, i);
                    fn->params[i]->is_unused_attr = params[i].is_unused || (params[i].name.ptr == NULL);
                    fn->params[i]->origin_flags = dorigin;
                    if (p->safec_mode && params[i].sc != NULL && params[i].sc->has_any) {
                        safec_apply_attrs_to_decl(p, &fn->params[i]->safec, params[i].sc,
                                                  params[i].loc, dorigin);
                    }
                }
                uint32_t saved_fn_unsafe = p->cur_unsafe_region;
                if (p->safec_mode && fn->safec != NULL && fn->safec->is_unsafe) {
                    p->cur_unsafe_region = fn->safec->unsafe_region_id;
                }
                size_t fn_err_start = p->diags->error_count;
                fn->body = parse_block(p);
                p->cur_unsafe_region = saved_fn_unsafe;
                parser_check_func_warnings(p, fn);
                if (p->diags->error_count > fn_err_start) {
                    p->had_error = true;
                }
                pop_scope(p);

                /* Verify every goto label in this function was defined */
                for (const LabelRec *lr = p->cur_labels; lr != NULL; lr = lr->next) {
                    if (lr->used && !lr->defined) {
                        zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, lr->loc,
                                       "use of undeclared label '%s'", lr->name.ptr);
                        p->had_error = true;
                    }
                }
                p->cur_labels = NULL;
                p->cur_func = NULL;

                if (use_body_arena) {
                    const ZeusGlobal *local_globals = (saved_gtail != NULL)
                                                         ? saved_gtail->next
                                                         : p->global_head;
                    if (!p->had_error && p->stream_active &&
                        p->fast_cb(fn, local_globals, p->fast_ud)) {
                        if (saved_gtail != NULL) {
                            saved_gtail->next = NULL;
                        } else {
                            p->global_head = NULL;
                        }
                        p->global_tail = saved_gtail;
                        p->global_count = saved_gcnt;
                        fn->body = NULL;
                        fn->params = NULL;
                        fn->locals_head = NULL;
                        fn->locals_tail = NULL;
                        zeus_arena_reset(p->body_arena);
                    } else {
                        p->stream_active = false;
                        zeus_arena_reset(p->body_arena);
                    }
                    p->arena = saved_arena;
                }
                return true;
            }
        } else if (name.ptr != NULL) {
            bool ds_is_auto_inf = is_auto_inferred_type(p, ds.type);
            bool is_auto_inf = is_auto_inferred_type(p, ty);
            if (ds_is_auto_inf && !is_auto_inf) {
                parse_error(p, dloc, "cannot combine 'auto' type deduction with pointer or array declarator");
            }
            ZeusInit *pre_auto_init = NULL;
            if (is_auto_inf) {
                if (match(p, TOK_ASSIGN)) {
                    pre_auto_init = parse_auto_inferred_init(p, dloc, &ty);
                } else {
                    parse_error(p, dloc, "'auto' variable requires an initializer");
                    ty = p->ty_int;
                }
            }
            ZeusGlobal *g = add_global(p, name, ty, dloc,
                                      ds.is_static || ds.is_register || ds.is_constexpr,
                                      ds.is_extern, ds.is_tls, true);
            g->origin_flags = dorigin;
            if (decl_weak) { g->is_weak = true; }
            if (decl_attrs.visibility != 0u) { g->visibility = decl_attrs.visibility; }
            if (p->safec_mode && decl_attrs.sc.has_any) {
                safec_apply_attrs_to_decl(p, &g->safec, &decl_attrs.sc, dloc, dorigin);
                if (g->safec != NULL && g->safec->has_guarded_by &&
                    g->safec->guarded_by_expr == NULL &&
                    g->safec->guarded_by_tok_start < g->safec->guarded_by_tok_end) {
                    g->safec->guarded_by_expr = safec_resolve_expr_range(
                        p, g->safec->guarded_by_tok_start, g->safec->guarded_by_tok_end);
                    if (g->safec->guarded_by_tok_start < (uint32_t)p->count &&
                        p->tokens[g->safec->guarded_by_tok_start].kind == TOK_IDENT) {
                        g->safec->guarded_by_name = p->tokens[g->safec->guarded_by_tok_start].text;
                    }
                }
                if (g->safec != NULL && g->safec->has_pt_guarded_by &&
                    g->safec->pt_guarded_by_expr == NULL &&
                    g->safec->pt_guarded_by_tok_start < g->safec->pt_guarded_by_tok_end) {
                    g->safec->pt_guarded_by_expr = safec_resolve_expr_range(
                        p, g->safec->pt_guarded_by_tok_start, g->safec->pt_guarded_by_tok_end);
                    if (g->safec->pt_guarded_by_tok_start < (uint32_t)p->count &&
                        p->tokens[g->safec->pt_guarded_by_tok_start].kind == TOK_IDENT) {
                        g->safec->pt_guarded_by_name = p->tokens[g->safec->pt_guarded_by_tok_start].text;
                    }
                }
            }
            if (is_auto_inf) {
                g->init = pre_auto_init;
                g->type = ty;
                g->is_defined = true;
                if (pre_auto_init != NULL) {
                    record_const_metadata(p, dloc, ds.is_constexpr, ty, g->init, NULL, g);
                }
            } else if (match(p, TOK_ASSIGN)) {
                if (ty->kind == TY_ARRAY && ty->is_incomplete) {
                    ty = clone_type(p->decl_arena, ty);
                }
                bool stream_init = p->stream_active && p->body_arena != NULL &&
                                   p->stream_allow_globals && !p->had_error;
                ZeusArena *saved_init_arena = p->arena;
                if (stream_init) {
                    p->arena = p->body_arena;
                }
                g->init = parse_initializer(p, ty);
                g->is_defined = true;
                record_const_metadata(p, dloc, ds.is_constexpr, ty, g->init, NULL, g);
                if (stream_init) {
                    p->arena = saved_init_arena;
                }
                g->type = composite_type(p, g->type, ty);
                if (stream_init) {
                    if (!p->had_error && p->stream_active) {
                        ZeusGlobal tmp_g = *g;
                        tmp_g.next = NULL;
                        if (p->fast_cb(NULL, &tmp_g, p->fast_ud)) {
                            g->init = NULL;
                            g->is_emitted = true;
                        } else {
                            p->stream_active = false;
                        }
                    }
                    zeus_arena_reset(p->body_arena);
                }
            } else if (ds.is_constexpr) {
                parse_error(p, dloc, "constexpr variable requires an initializer");
            }
        }

        first_decl = false;
        if (!match(p, TOK_COMMA)) {
            break;
        }
        if (is_auto_inferred_type(p, ds.type)) {
            parse_error(p, dloc, "'auto' declaration cannot declare multiple variables");
        }
    }

    return expect(p, TOK_SEMI, "';'");
}

static void register_compiler_builtins(Parser *p) {
    if (p->builtins_registered) { return; }
    p->builtins_registered = true;

    ZeusArena *saved_arena = p->arena;
    ZeusArena *arena = p->decl_arena;
    p->arena = arena;
    ZeusInterner *interner = p->interner;

    struct {
        const char *name;
        ZeusType *ret;
        ZeusType *p0;
        bool variadic;
    } builtins[] = {
        {"__builtin_va_start", p->ty_void, NULL, true},
        {"__builtin_va_end", p->ty_void, NULL, true},
        {"__builtin_va_copy", p->ty_void, NULL, true},
        {"__atomic_load", p->ty_void, NULL, true},
        {"__atomic_load_n", p->ty_int, NULL, true},
        {"__atomic_store", p->ty_void, NULL, true},
        {"__atomic_store_n", p->ty_void, NULL, true},
        {"__atomic_exchange", p->ty_void, NULL, true},
        {"__atomic_exchange_n", p->ty_int, NULL, true},
        {"__atomic_fetch_add", p->ty_int, NULL, true},
        {"__atomic_fetch_sub", p->ty_int, NULL, true},
        {"__atomic_fetch_and", p->ty_int, NULL, true},
        {"__atomic_fetch_or", p->ty_int, NULL, true},
        {"__atomic_fetch_xor", p->ty_int, NULL, true},
        {"__atomic_fetch_nand", p->ty_int, NULL, true},
        {"__atomic_add_fetch", p->ty_int, NULL, true},
        {"__atomic_sub_fetch", p->ty_int, NULL, true},
        {"__atomic_and_fetch", p->ty_int, NULL, true},
        {"__atomic_or_fetch", p->ty_int, NULL, true},
        {"__atomic_xor_fetch", p->ty_int, NULL, true},
        {"__atomic_nand_fetch", p->ty_int, NULL, true},
        {"__atomic_compare_exchange", p->ty_bool, NULL, true},
        {"__atomic_compare_exchange_n", p->ty_bool, NULL, true},
        {"__atomic_is_lock_free", p->ty_bool, NULL, true},
        {"__atomic_always_lock_free", p->ty_bool, NULL, true},
        {"__atomic_test_and_set", p->ty_bool, NULL, true},
        {"__atomic_clear", p->ty_void, NULL, true},
        {"__c11_atomic_init", p->ty_void, NULL, true},
        {"__c11_atomic_load", p->ty_int, NULL, true},
        {"__c11_atomic_store", p->ty_void, NULL, true},
        {"__c11_atomic_exchange", p->ty_int, NULL, true},
        {"__c11_atomic_compare_exchange_strong", p->ty_bool, NULL, true},
        {"__c11_atomic_compare_exchange_weak", p->ty_bool, NULL, true},
        {"__c11_atomic_fetch_add", p->ty_int, NULL, true},
        {"__c11_atomic_fetch_sub", p->ty_int, NULL, true},
        {"__c11_atomic_fetch_and", p->ty_int, NULL, true},
        {"__c11_atomic_fetch_or", p->ty_int, NULL, true},
        {"__c11_atomic_fetch_xor", p->ty_int, NULL, true},
        {"__c11_atomic_fetch_nand", p->ty_int, NULL, true},
        {"__c11_atomic_is_lock_free", p->ty_bool, NULL, true},
        {"__sync_val_compare_and_swap", p->ty_int, NULL, true},
        {"__sync_bool_compare_and_swap", p->ty_bool, NULL, true},
        {"__sync_fetch_and_add", p->ty_int, NULL, true},
        {"__sync_fetch_and_sub", p->ty_int, NULL, true},
        {"__sync_fetch_and_and", p->ty_int, NULL, true},
        {"__sync_fetch_and_or", p->ty_int, NULL, true},
        {"__sync_fetch_and_xor", p->ty_int, NULL, true},
        {"__sync_fetch_and_nand", p->ty_int, NULL, true},
        {"__sync_add_and_fetch", p->ty_int, NULL, true},
        {"__sync_sub_and_fetch", p->ty_int, NULL, true},
        {"__sync_and_and_fetch", p->ty_int, NULL, true},
        {"__sync_or_and_fetch", p->ty_int, NULL, true},
        {"__sync_xor_and_fetch", p->ty_int, NULL, true},
        {"__sync_nand_and_fetch", p->ty_int, NULL, true},
        {"__sync_lock_test_and_set", p->ty_int, NULL, true},
        {"__sync_lock_release", p->ty_void, NULL, true},
        {"__builtin_add_overflow", p->ty_bool, NULL, true},
        {"__builtin_sub_overflow", p->ty_bool, NULL, true},
        {"__builtin_mul_overflow", p->ty_bool, NULL, true},
        {"__builtin_add_overflow_p", p->ty_bool, NULL, true},
        {"__builtin_sub_overflow_p", p->ty_bool, NULL, true},
        {"__builtin_mul_overflow_p", p->ty_bool, NULL, true},
        {"__builtin_sadd_overflow", p->ty_bool, NULL, true},
        {"__builtin_saddl_overflow", p->ty_bool, NULL, true},
        {"__builtin_saddll_overflow", p->ty_bool, NULL, true},
        {"__builtin_uadd_overflow", p->ty_bool, NULL, true},
        {"__builtin_uaddl_overflow", p->ty_bool, NULL, true},
        {"__builtin_uaddll_overflow", p->ty_bool, NULL, true},
        {"__builtin_ssub_overflow", p->ty_bool, NULL, true},
        {"__builtin_ssubl_overflow", p->ty_bool, NULL, true},
        {"__builtin_ssubll_overflow", p->ty_bool, NULL, true},
        {"__builtin_usub_overflow", p->ty_bool, NULL, true},
        {"__builtin_usubl_overflow", p->ty_bool, NULL, true},
        {"__builtin_usubll_overflow", p->ty_bool, NULL, true},
        {"__builtin_smul_overflow", p->ty_bool, NULL, true},
        {"__builtin_smull_overflow", p->ty_bool, NULL, true},
        {"__builtin_smulll_overflow", p->ty_bool, NULL, true},
        {"__builtin_umul_overflow", p->ty_bool, NULL, true},
        {"__builtin_umull_overflow", p->ty_bool, NULL, true},
        {"__builtin_umulll_overflow", p->ty_bool, NULL, true},
        {"__builtin_assume_aligned", make_ptr_type(p, p->ty_void), NULL, true},
        {"__builtin_return_address", make_ptr_type(p, p->ty_void), p->ty_uint, false},
        {"__builtin_clzg", p->ty_int, NULL, true},
        {"__builtin_ctzg", p->ty_int, NULL, true},
        {"__builtin_clrsb", p->ty_int, p->ty_int, false},
        {"__builtin_clrsbl", p->ty_int, p->ty_long, false},
        {"__builtin_clrsbll", p->ty_int, p->ty_llong, false},
        {"__builtin_parity", p->ty_int, p->ty_uint, false},
        {"__builtin_parityl", p->ty_int, p->ty_ulong, false},
        {"__builtin_parityll", p->ty_int, p->ty_ullong, false},
        {"__builtin_bitreverse8", p->ty_uchar, p->ty_uchar, false},
        {"__builtin_bitreverse16", p->ty_ushort, p->ty_ushort, false},
        {"__builtin_bitreverse32", p->ty_uint, p->ty_uint, false},
        {"__builtin_bitreverse64", p->ty_ullong, p->ty_ullong, false},
        {"__builtin_rotateleft8", p->ty_uchar, NULL, true},
        {"__builtin_rotateleft16", p->ty_ushort, NULL, true},
        {"__builtin_rotateleft32", p->ty_uint, NULL, true},
        {"__builtin_rotateleft64", p->ty_ullong, NULL, true},
        {"__builtin_rotateright8", p->ty_uchar, NULL, true},
        {"__builtin_rotateright16", p->ty_ushort, NULL, true},
        {"__builtin_rotateright32", p->ty_uint, NULL, true},
        {"__builtin_rotateright64", p->ty_ullong, NULL, true},
        {"__builtin___memcpy_chk", make_ptr_type(p, p->ty_void), NULL, true},
        {"__builtin___memmove_chk", make_ptr_type(p, p->ty_void), NULL, true},
        {"__builtin___memset_chk", make_ptr_type(p, p->ty_void), NULL, true},
        {"__builtin___strcpy_chk", make_ptr_type(p, p->ty_char), NULL, true},
        {"__builtin___strncpy_chk", make_ptr_type(p, p->ty_char), NULL, true},
        {"__builtin___strcat_chk", make_ptr_type(p, p->ty_char), NULL, true},
        {"__builtin___strncat_chk", make_ptr_type(p, p->ty_char), NULL, true},
        {"__builtin___stpcpy_chk", make_ptr_type(p, p->ty_char), NULL, true},
        {"__builtin___stpncpy_chk", make_ptr_type(p, p->ty_char), NULL, true},
        {"__builtin___sprintf_chk", p->ty_int, NULL, true},
        {"__builtin___snprintf_chk", p->ty_int, NULL, true},
        {"__builtin___vsprintf_chk", p->ty_int, NULL, true},
        {"__builtin___vsnprintf_chk", p->ty_int, NULL, true},
        {"__atomic_thread_fence", p->ty_void, NULL, true},
        {"__atomic_signal_fence", p->ty_void, NULL, true},
        {"__sync_synchronize", p->ty_void, NULL, true},
        {"__builtin_unreachable", p->ty_void, NULL, false},
        {"__builtin_trap", p->ty_void, NULL, false},
        {"__builtin_frame_address", make_ptr_type(p, p->ty_void), p->ty_uint, false},
        {"__builtin_sponentry", make_ptr_type(p, p->ty_void), NULL, false},
        {"__builtin_alloca", make_ptr_type(p, p->ty_void), get_size_t_type(p), false},
        {"__alloca", make_ptr_type(p, p->ty_void), get_size_t_type(p), false},
        {"__builtin_fabsf", p->ty_float, p->ty_float, false},
        {"__builtin_fabs", p->ty_double, p->ty_double, false},
        {"__builtin_fabsl", p->ty_ldouble, p->ty_ldouble, false},
        {"__builtin_copysign", p->ty_double, p->ty_double, false},
        {"__builtin_copysignf", p->ty_float, p->ty_float, false},
        {"__builtin_copysignl", p->ty_ldouble, p->ty_ldouble, false},
        {"__builtin_llabs", p->ty_llong, p->ty_llong, false},
        {"__builtin_huge_val", p->ty_double, NULL, false},
        {"__builtin_huge_valf", p->ty_float, NULL, false},
        {"__builtin_huge_vall", p->ty_ldouble, NULL, false},
        {"__builtin_inf", p->ty_double, NULL, false},
        {"__builtin_inff", p->ty_float, NULL, false},
        {"__builtin_infl", p->ty_ldouble, NULL, false},
        {"__builtin_nan", p->ty_double, make_ptr_type(p, p->ty_char), false},
        {"__builtin_nanf", p->ty_float, make_ptr_type(p, p->ty_char), false},
        {"__builtin_nanl", p->ty_ldouble, make_ptr_type(p, p->ty_char), false},
        {"__builtin_isnan", p->ty_int, NULL, true},
        {"__builtin_isinf", p->ty_int, NULL, true},
        {"__builtin_isfinite", p->ty_int, NULL, true},
        {"__builtin_isunordered", p->ty_int, NULL, true},
        {"__builtin_isgreater", p->ty_int, NULL, true},
        {"__builtin_isgreaterequal", p->ty_int, NULL, true},
        {"__builtin_isless", p->ty_int, NULL, true},
        {"__builtin_islessequal", p->ty_int, NULL, true},
        {"__builtin_islessgreater", p->ty_int, NULL, true},
        {"__builtin_prefetch", p->ty_void, NULL, true},
        {"__builtin_clz", p->ty_int, p->ty_uint, false},
        {"__builtin_clzl", p->ty_int, p->ty_ulong, false},
        {"__builtin_clzll", p->ty_int, p->ty_ullong, false},
        {"__builtin_ctz", p->ty_int, p->ty_uint, false},
        {"__builtin_ctzl", p->ty_int, p->ty_ulong, false},
        {"__builtin_ctzll", p->ty_int, p->ty_ullong, false},
        {"__builtin_ffs", p->ty_int, p->ty_int, false},
        {"__builtin_ffsl", p->ty_int, p->ty_long, false},
        {"__builtin_ffsll", p->ty_int, p->ty_llong, false},
        {"__builtin_signbit", p->ty_int, p->ty_double, false},
        {"__builtin_signbitf", p->ty_int, p->ty_float, false},
        {"__builtin_signbitl", p->ty_int, p->ty_ldouble, false},
        {"__builtin_popcount", p->ty_int, p->ty_uint, false},
        {"__builtin_popcountl", p->ty_int, p->ty_ulong, false},
        {"__builtin_popcountll", p->ty_int, p->ty_ullong, false},
        {"__builtin_bswap16", p->ty_ushort, p->ty_ushort, false},
        {"__builtin_bswap32", p->ty_uint, p->ty_uint, false},
        {"__builtin_bswap64", p->ty_ullong, p->ty_ullong, false},
        {"_OSSwapInt16", p->ty_ushort, p->ty_ushort, false},
        {"_OSSwapInt32", p->ty_uint, p->ty_uint, false},
        {"_OSSwapInt64", p->ty_ullong, p->ty_ullong, false},
        {"__stosb", p->ty_void, NULL, false},
        {"__stosw", p->ty_void, NULL, false},
        {"__stosd", p->ty_void, NULL, false},
        {"__stosq", p->ty_void, NULL, false},
        {"__readgsbyte", p->ty_uchar, p->ty_ulong, false},
        {"__readgsword", p->ty_ushort, p->ty_ulong, false},
        {"__readgsdword", p->ty_ulong, p->ty_ulong, false},
        {"__readgsqword", p->ty_ullong, p->ty_ulong, false},
        {"__umulh", p->ty_ullong, p->ty_ullong, false},
        {"__builtin___clear_cache", p->ty_void, NULL, false},
        {"__builtin_wasm_memory_atomic_wait32", p->ty_int, NULL, false},
        {"__builtin_wasm_memory_atomic_notify", p->ty_uint, NULL, false},
        {"__builtin_wasm_memory_size", get_size_t_type(p), p->ty_int, false},
        {"__builtin_wasm_memory_grow", get_size_t_type(p), NULL, false},
        {"__builtin_wasm_memory_copy", p->ty_void, NULL, false},
        {"__builtin_wasm_memory_fill", p->ty_void, NULL, false},
    };
    for (size_t i = 0u; i < ZEUS_ARRAY_LEN(builtins); i++) {
        if (strncmp(builtins[i].name, "_OSSwapInt", 10u) == 0 &&
            !(p->target->os == ZEUS_OS_DARWIN && p->target->arch == ZEUS_ARCH_ARM64)) {
            continue;
        }
        if ((strncmp(builtins[i].name, "__stos", 6u) == 0 ||
             strncmp(builtins[i].name, "__readgs", 8u) == 0) &&
            !(p->target->os == ZEUS_OS_WINDOWS && p->target->arch == ZEUS_ARCH_X86_64)) {
            continue;
        }
        ZeusType *fty = ZEUS_ARENA_NEW(arena, ZeusType);
        fty->kind = TY_FUNC;
        fty->ret = builtins[i].ret;
        fty->is_variadic = builtins[i].variadic;
        fty->is_complete = true;
        if (strcmp(builtins[i].name, "__builtin___clear_cache") == 0) {
            ZeusType *vp = make_ptr_type(p, p->ty_void);
            fty->param_types = ZEUS_ARENA_NEW_ARRAY(arena, ZeusType *, 2u);
            fty->param_types[0] = vp;
            fty->param_types[1] = vp;
            fty->param_count = 2u;
        } else if (strcmp(builtins[i].name, "__builtin_wasm_memory_atomic_wait32") == 0) {
            fty->param_types = ZEUS_ARENA_NEW_ARRAY(arena, ZeusType *, 3u);
            fty->param_types[0] = make_ptr_type(p, p->ty_int);
            fty->param_types[1] = p->ty_int;
            fty->param_types[2] = p->ty_llong;
            fty->param_count = 3u;
        } else if (strcmp(builtins[i].name, "__builtin_wasm_memory_atomic_notify") == 0) {
            fty->param_types = ZEUS_ARENA_NEW_ARRAY(arena, ZeusType *, 2u);
            fty->param_types[0] = make_ptr_type(p, p->ty_int);
            fty->param_types[1] = p->ty_uint;
            fty->param_count = 2u;
        } else if (strcmp(builtins[i].name, "__builtin_wasm_memory_grow") == 0) {
            fty->param_types = ZEUS_ARENA_NEW_ARRAY(arena, ZeusType *, 2u);
            fty->param_types[0] = p->ty_int;
            fty->param_types[1] = get_size_t_type(p);
            fty->param_count = 2u;
        } else if (strcmp(builtins[i].name, "__builtin_wasm_memory_copy") == 0) {
            ZeusType *cvoid = ZEUS_ARENA_NEW(arena, ZeusType);
            *cvoid = *p->ty_void;
            cvoid->is_const = true;
            fty->param_types = ZEUS_ARENA_NEW_ARRAY(arena, ZeusType *, 3u);
            fty->param_types[0] = make_ptr_type(p, p->ty_void);
            fty->param_types[1] = make_ptr_type(p, cvoid);
            fty->param_types[2] = get_size_t_type(p);
            fty->param_count = 3u;
        } else if (strcmp(builtins[i].name, "__builtin_wasm_memory_fill") == 0) {
            fty->param_types = ZEUS_ARENA_NEW_ARRAY(arena, ZeusType *, 3u);
            fty->param_types[0] = make_ptr_type(p, p->ty_void);
            fty->param_types[1] = p->ty_int;
            fty->param_types[2] = get_size_t_type(p);
            fty->param_count = 3u;
        } else if (strcmp(builtins[i].name, "__stosb") == 0 ||
                   strcmp(builtins[i].name, "__stosw") == 0 ||
                   strcmp(builtins[i].name, "__stosd") == 0 ||
                   strcmp(builtins[i].name, "__stosq") == 0) {
            ZeusType *elem = p->ty_uchar;
            if (builtins[i].name[6] == 'w') { elem = p->ty_ushort; }
            else if (builtins[i].name[6] == 'd') { elem = p->ty_ulong; }
            else if (builtins[i].name[6] == 'q') { elem = p->ty_ullong; }
            fty->param_types = ZEUS_ARENA_NEW_ARRAY(arena, ZeusType *, 3u);
            fty->param_types[0] = make_ptr_type(p, elem);
            fty->param_types[1] = elem;
            fty->param_types[2] = get_size_t_type(p);
            fty->param_count = 3u;
        } else if (strcmp(builtins[i].name, "__builtin_copysign") == 0 ||
                   strcmp(builtins[i].name, "__builtin_copysignf") == 0 ||
                   strcmp(builtins[i].name, "__builtin_copysignl") == 0 ||
                   strcmp(builtins[i].name, "__umulh") == 0) {
            fty->param_types = ZEUS_ARENA_NEW_ARRAY(arena, ZeusType *, 2u);
            fty->param_types[0] = builtins[i].p0;
            fty->param_types[1] = builtins[i].p0;
            fty->param_count = 2u;
        } else if (builtins[i].p0 != NULL) {
            fty->param_types = ZEUS_ARENA_NEW_ARRAY(arena, ZeusType *, 1u);
            fty->param_types[0] = builtins[i].p0;
            fty->param_count = 1u;
        }
        ZeusFunc *bfn = ZEUS_ARENA_NEW(arena, ZeusFunc);
        bfn->id = p->func_count;
        bfn->name = zeus_intern(interner, builtins[i].name);
        if (strcmp(builtins[i].name, "__builtin___clear_cache") == 0) {
            bfn->asm_name = zeus_intern(interner, "__clear_cache");
        }
        bfn->type = fty;
        bfn->is_extern = true;
        bfn->origin_flags = ZEUS_FILE_SYSTEM;
        if (p->func_tail == NULL) { p->func_head = bfn; p->func_tail = bfn; }
        else { p->func_tail->next = bfn; p->func_tail = bfn; }
        p->func_count++;
        ptrmap_put(arena, &p->func_map, bfn->name, bfn);
    }

    {
        ZeusType *vp = make_ptr_type(p, p->ty_void);
        ZeusType *cp = make_ptr_type(p, p->ty_char);
        ZeusType *sz_ty = get_size_t_type(p);
        const struct {
            const char *bname;
            const char *cname;
            ZeusType *ret;
            ZeusType *p0;
            ZeusType *p1;
            ZeusType *p2;
            bool variadic;
        } libc_builtins[] = {
            {"__builtin_abort",    "abort",    p->ty_void, NULL, NULL, NULL, false},
            {"__builtin_exit",     "exit",     p->ty_void, p->ty_int, NULL, NULL, false},
            {"__builtin_memcpy",   "memcpy",   vp,        vp,   vp,   sz_ty, false},
            {"__builtin_memmove",  "memmove",  vp,        vp,   vp,   sz_ty, false},
            {"__builtin_memset",   "memset",   vp,        vp,   p->ty_int, sz_ty, false},
            {"__builtin_memcmp",   "memcmp",   p->ty_int,  vp,   vp,   sz_ty, false},
            {"__builtin_strlen",   "strlen",   sz_ty,     cp,   NULL, NULL, false},
            {"__builtin_strcmp",   "strcmp",   p->ty_int,  cp,   cp,   NULL, false},
            {"__builtin_strncmp",  "strncmp",  p->ty_int,  cp,   cp,   sz_ty, false},
            {"__builtin_strcpy",   "strcpy",   cp,        cp,   cp,   NULL, false},
            {"__builtin_strncpy",  "strncpy",  cp,        cp,   cp,   sz_ty, false},
            {"__builtin_strcat",   "strcat",   cp,        cp,   cp,   NULL, false},
            {"__builtin_strncat",  "strncat",  cp,        cp,   cp,   sz_ty, false},
            {"__builtin_strchr",   "strchr",   cp,        cp,   p->ty_int, NULL, false},
            {"__builtin_strrchr",  "strrchr",  cp,        cp,   p->ty_int, NULL, false},
            {"__builtin_strstr",   "strstr",   cp,        cp,   cp,   NULL, false},
            {"__builtin_memchr",   "memchr",   vp,        vp,   p->ty_int, sz_ty, false},
            {"__builtin_strdup",   "strdup",   cp,        cp,   NULL, NULL, false},
            {"__builtin_malloc",   "malloc",   vp,        sz_ty, NULL, NULL, false},
            {"__builtin_calloc",   "calloc",   vp,        sz_ty, sz_ty, NULL, false},
            {"__builtin_realloc",  "realloc",  vp,        vp,   sz_ty, NULL, false},
            {"__builtin_free",     "free",     p->ty_void, vp,   NULL, NULL, false},
            {"__builtin_printf",   "printf",   p->ty_int,  cp,   NULL, NULL, true},
            {"__builtin_sprintf",  "sprintf",  p->ty_int,  cp,   cp,   NULL, true},
            {"__builtin_snprintf", "snprintf", p->ty_int,  cp,   sz_ty, cp, true},
            {"__builtin_puts",     "puts",     p->ty_int,  cp,   NULL, NULL, false},
            {"__builtin_putchar",  "putchar",  p->ty_int,  p->ty_int, NULL, NULL, false},
            {"__builtin_abs",      "abs",      p->ty_int,  p->ty_int, NULL, NULL, false},
            {"__builtin_labs",     "labs",     p->ty_long, p->ty_long, NULL, NULL, false},
        };
        for (size_t i = 0u; i < ZEUS_ARRAY_LEN(libc_builtins); i++) {
            ZeusType *fty = ZEUS_ARENA_NEW(arena, ZeusType);
            fty->kind = TY_FUNC;
            fty->ret = libc_builtins[i].ret;
            fty->is_variadic = libc_builtins[i].variadic;
            fty->is_complete = true;
            uint32_t pc = 0u;
            if (libc_builtins[i].p0 != NULL) { pc = 1u; }
            if (libc_builtins[i].p1 != NULL) { pc = 2u; }
            if (libc_builtins[i].p2 != NULL) { pc = 3u; }
            if (pc > 0u) {
                fty->param_types = ZEUS_ARENA_NEW_ARRAY(arena, ZeusType *, pc);
                fty->param_types[0] = libc_builtins[i].p0;
                if (pc >= 2u) { fty->param_types[1] = libc_builtins[i].p1; }
                if (pc >= 3u) { fty->param_types[2] = libc_builtins[i].p2; }
                fty->param_count = pc;
            }
            ZeusFunc *bfn = ZEUS_ARENA_NEW(arena, ZeusFunc);
            bfn->id = p->func_count;
            bfn->name = zeus_intern(interner, libc_builtins[i].bname);
            bfn->asm_name = zeus_intern(interner, libc_builtins[i].cname);
            bfn->type = fty;
            bfn->is_extern = true;
            if (p->func_tail == NULL) { p->func_head = bfn; p->func_tail = bfn; }
            else { p->func_tail->next = bfn; p->func_tail = bfn; }
            p->func_count++;
            ptrmap_put(arena, &p->func_map, bfn->name, bfn);
        }
    }
    p->arena = saved_arena;
}

static void unused_fn_walk_stmt(const ZeusStmt *s, const ZeusFunc *cur_fn,
                                uint8_t *used, uint32_t func_count);
static void unused_fn_walk_expr(const ZeusExpr *e, const ZeusFunc *cur_fn,
                                uint8_t *used, uint32_t func_count);

static void unused_fn_walk_init(const ZeusInit *in, const ZeusFunc *cur_fn,
                                uint8_t *used, uint32_t func_count) {
    if (in == NULL) { return; }
    if (in->kind == INIT_EXPR) {
        unused_fn_walk_expr(in->expr, cur_fn, used, func_count);
    } else if (in->kind == INIT_LIST) {
        for (const ZeusInitItem *it = in->items; it != NULL; it = it->next) {
            unused_fn_walk_init(it->value, cur_fn, used, func_count);
        }
    }
}

static void unused_fn_walk_expr(const ZeusExpr *e, const ZeusFunc *cur_fn,
                                uint8_t *used, uint32_t func_count) {
    if (e == NULL) { return; }
    switch (e->kind) {
        case EXPR_FUNC_REF:
            if (e->func_ref != NULL && e->func_ref != cur_fn && e->func_ref->id < func_count) {
                used[e->func_ref->id] = 1u;
            }
            break;
        case EXPR_UNARY:
        case EXPR_POST_INC:
        case EXPR_POST_DEC:
            unused_fn_walk_expr(e->unary.operand, cur_fn, used, func_count);
            break;
        case EXPR_BINARY:
            unused_fn_walk_expr(e->binary.lhs, cur_fn, used, func_count);
            unused_fn_walk_expr(e->binary.rhs, cur_fn, used, func_count);
            break;
        case EXPR_ASSIGN:
            unused_fn_walk_expr(e->assign.lhs, cur_fn, used, func_count);
            unused_fn_walk_expr(e->assign.rhs, cur_fn, used, func_count);
            break;
        case EXPR_TERNARY:
            unused_fn_walk_expr(e->ternary.cond, cur_fn, used, func_count);
            unused_fn_walk_expr(e->ternary.then_expr, cur_fn, used, func_count);
            unused_fn_walk_expr(e->ternary.else_expr, cur_fn, used, func_count);
            break;
        case EXPR_CAST:
            unused_fn_walk_expr(e->cast.operand, cur_fn, used, func_count);
            break;
        case EXPR_CALL:
            unused_fn_walk_expr(e->call.callee, cur_fn, used, func_count);
            for (uint32_t i = 0u; i < e->call.arg_count; i++) {
                unused_fn_walk_expr(e->call.args[i], cur_fn, used, func_count);
            }
            break;
        case EXPR_COMMA:
            unused_fn_walk_expr(e->comma.lhs, cur_fn, used, func_count);
            unused_fn_walk_expr(e->comma.rhs, cur_fn, used, func_count);
            break;
        case EXPR_MEMBER:
            unused_fn_walk_expr(e->member.base, cur_fn, used, func_count);
            break;
        case EXPR_COMPOUND_LIT:
            unused_fn_walk_init(e->compound_lit.init, cur_fn, used, func_count);
            break;
        case EXPR_VA_ARG:
            unused_fn_walk_expr(e->va_arg_expr.ap, cur_fn, used, func_count);
            break;
        case EXPR_SAFEC_TAKE:
            unused_fn_walk_expr(e->safec_take.lval, cur_fn, used, func_count);
            break;
        case EXPR_SAFEC_INTRINSIC:
            unused_fn_walk_expr(e->safec_intr.arg0, cur_fn, used, func_count);
            unused_fn_walk_expr(e->safec_intr.arg1, cur_fn, used, func_count);
            unused_fn_walk_expr(e->safec_intr.arg2, cur_fn, used, func_count);
            break;
        case EXPR_STMT_EXPR:
            unused_fn_walk_stmt(e->stmt_expr.block, cur_fn, used, func_count);
            unused_fn_walk_expr(e->stmt_expr.result, cur_fn, used, func_count);
            break;
        default:
            break;
    }
}

static void unused_fn_walk_stmt(const ZeusStmt *s, const ZeusFunc *cur_fn,
                                uint8_t *used, uint32_t func_count) {
    if (s == NULL) { return; }
    switch (s->kind) {
        case STMT_EXPR:
            unused_fn_walk_expr(s->expr, cur_fn, used, func_count);
            break;
        case STMT_BLOCK:
            for (const ZeusStmt *c = s->block.first; c != NULL; c = c->next) {
                unused_fn_walk_stmt(c, cur_fn, used, func_count);
            }
            break;
        case STMT_VAR_DECL:
            unused_fn_walk_init(s->var_decl.init, cur_fn, used, func_count);
            if (s->var_decl.var != NULL && s->var_decl.var->static_global != NULL) {
                unused_fn_walk_init(s->var_decl.var->static_global->init, cur_fn, used, func_count);
            }
            break;
        case STMT_IF:
            unused_fn_walk_expr(s->if_stmt.cond, cur_fn, used, func_count);
            unused_fn_walk_stmt(s->if_stmt.then_stmt, cur_fn, used, func_count);
            unused_fn_walk_stmt(s->if_stmt.else_stmt, cur_fn, used, func_count);
            break;
        case STMT_WHILE:
        case STMT_DO_WHILE:
            unused_fn_walk_expr(s->loop.cond, cur_fn, used, func_count);
            unused_fn_walk_stmt(s->loop.body, cur_fn, used, func_count);
            break;
        case STMT_FOR:
            for (const ZeusStmt *is = s->for_stmt.init; is != NULL; is = is->next) {
                unused_fn_walk_stmt(is, cur_fn, used, func_count);
            }
            unused_fn_walk_expr(s->for_stmt.cond, cur_fn, used, func_count);
            unused_fn_walk_expr(s->for_stmt.post, cur_fn, used, func_count);
            unused_fn_walk_stmt(s->for_stmt.body, cur_fn, used, func_count);
            break;
        case STMT_SWITCH:
            unused_fn_walk_expr(s->switch_stmt.cond, cur_fn, used, func_count);
            unused_fn_walk_stmt(s->switch_stmt.body, cur_fn, used, func_count);
            break;
        case STMT_CASE:
        case STMT_DEFAULT:
            unused_fn_walk_stmt(s->case_stmt.body, cur_fn, used, func_count);
            break;
        case STMT_LABEL:
            unused_fn_walk_stmt(s->label_stmt.body, cur_fn, used, func_count);
            break;
        case STMT_RETURN:
            unused_fn_walk_expr(s->ret.value, cur_fn, used, func_count);
            break;
        default:
            break;
    }
}

static bool zeus_parse_impl(ZeusTokenList *tokens, const ZeusTarget *target,
                           ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                           ZeusFastEmitFuncCb cb, void *cb_ud,
                           ZeusChunkRefillCb refill_cb, void *refill_ud,
                           bool allow_globals, bool safec_mode, bool c23_mode,
                           bool record_type_decls,
                           bool *out_stream_ok, ZeusProgram *out_prog) {
    ZEUS_ASSERT(tokens != NULL && target != NULL && arena != NULL && interner != NULL &&
               diags != NULL && out_prog != NULL);

    ZeusArena body_arena;
    bool use_stream = (cb != NULL && !safec_mode && !c23_mode);
    if (use_stream) {
        zeus_arena_init(&body_arena, allow_globals ? (128u * 1024u) : (32u * 1024u));
    }

    Parser p;
    memset(&p, 0, sizeof(p));
    p.tok_list = tokens;
    p.tokens = tokens->data;
    p.count = tokens->count;
    p.eff_limit = tokens->data != NULL ? tokens->count : 0u;
    p.target = target;
    p.arena = arena;
    p.decl_arena = arena;
    p.body_arena = use_stream ? &body_arena : NULL;
    p.fast_cb = cb;
    p.fast_ud = cb_ud;
    p.stream_active = use_stream;
    p.stream_allow_globals = allow_globals;
    p.interner = interner;
    p.diags = diags;
    p.safec_mode = safec_mode;
    p.c23_mode = c23_mode;
    p.record_type_decls = record_type_decls;
    p.cur_unsafe_region = UINT32_MAX;
    p.synthetic_eof.kind = TOK_EOF;

    p.ty_void = make_prim_type(arena, TY_VOID, 0u, 1u, false);
    p.ty_bool = make_prim_type(arena, TY_BOOL, 1u, 1u, true);
    p.ty_char = make_prim_type(arena, TY_CHAR, 1u, 1u, !target->char_is_signed);
    p.ty_schar = make_prim_type(arena, TY_SCHAR, 1u, 1u, false);
    p.ty_uchar = make_prim_type(arena, TY_UCHAR, 1u, 1u, true);
    p.ty_short = make_prim_type(arena, TY_SHORT, 2u, 2u, false);
    p.ty_ushort = make_prim_type(arena, TY_USHORT, 2u, 2u, true);
    p.ty_int = make_prim_type(arena, TY_INT, 4u, 4u, false);
    p.ty_uint = make_prim_type(arena, TY_UINT, 4u, 4u, true);
    p.ty_long = make_prim_type(arena, TY_LONG, target->long_size, target->long_size, false);
    p.ty_ulong = make_prim_type(arena, TY_ULONG, target->long_size, target->long_size, true);
    p.ty_llong = make_prim_type(arena, TY_LLONG, 8u, 8u, false);
    p.ty_ullong = make_prim_type(arena, TY_ULLONG, 8u, 8u, true);
    p.ty_i128 = make_prim_type(arena, TY_INT128, 16u, 16u, false);
    p.ty_u128 = make_prim_type(arena, TY_UINT128, 16u, 16u, true);
    p.ty_f16 = make_prim_type(arena, TY_F16, 2u, 2u, false);
    p.ty_float = make_prim_type(arena, TY_FLOAT, 4u, 4u, false);
    p.ty_double = make_prim_type(arena, TY_DOUBLE, 8u, 8u, false);
    p.ty_ldouble = make_prim_type(arena, TY_LDOUBLE, target->long_double_size,
                                  target->long_double_size >= 16u ? 16u : 8u, false);
    p.ty_nullptr = make_prim_type(arena, TY_NULLPTR, target->ptr_size, target->ptr_size, true);
    p.ty_auto = make_prim_type(arena, TY_VOID, 0u, 1u, false);
    p.ty_auto->canon = p.ty_auto;

    size_t start_errors = diags->error_count;
    push_scope(&p);
    p.global_scope = p.cur_scope;

    for (;;) {
        while (peek(&p)->kind != TOK_EOF && !zeus_diag_limit_reached(diags)) {
            if (!parse_top_level(&p)) {
                while (peek(&p)->kind != TOK_EOF && peek(&p)->kind != TOK_SEMI &&
                       peek(&p)->kind != TOK_RBRACE) {
                    (void)advance(&p);
                }
                if (peek(&p)->kind != TOK_EOF) {
                    (void)advance(&p);
                }
            }
            if (use_stream && !p.stream_active) {
                /* Abort streaming parse immediately so caller can cleanly re-parse for full IR */
                break;
            }
            if (p.body_arena != NULL) {
                zeus_arena_reset(p.body_arena);
            }
        }
        if ((use_stream && !p.stream_active) || refill_cb == NULL ||
            zeus_diag_limit_reached(diags)) {
            break;
        }
        if (!refill_cb(tokens, refill_ud)) {
            p.stream_active = false;
            break;
        }
        p.tokens = tokens->data;
        p.count = tokens->count;
        p.pos = 0u;
        p.eff_limit = tokens->data != NULL ? tokens->count : 0u;
        if (peek(&p)->kind == TOK_EOF) {
            break;
        }
    }

    if (use_stream) {
        zeus_arena_free(&body_arena);
    }

    /* N1570 §6.9.2p3: tentative definition with internal linkage must not have incomplete type */
    if (!p.had_error && !(use_stream && !p.stream_active)) {
        if (p.safec_mode) {
            safec_resolve_global_lock_orders(&p);
        }
        for (ZeusGlobal *g = p.global_head; g != NULL; g = g->next) {
            if (g->is_static && !g->is_extern && g->init == NULL &&
                refresh_tag_type(g->type)->is_incomplete) {
                parse_error(&p, g->loc, "tentative definition with internal linkage has incomplete type");
            }
        }
        /* -Wunused-function: warn on unreferenced defined static non-inline functions */
        if ((p.diags->warn_flags & ZEUS_WARN_UNUSED_FUNCTION) != 0u &&
            (p.diags->warn_flags & ZEUS_WARN_SUPPRESS_ALL) == 0u && p.func_count > 0u) {
            uint8_t *used = (uint8_t *)calloc(p.func_count, 1u);
            if (used != NULL) {
                for (const ZeusGlobal *g = p.global_head; g != NULL; g = g->next) {
                    if (g->init != NULL) {
                        unused_fn_walk_init(g->init, NULL, used, p.func_count);
                    }
                }
                for (const ZeusFunc *fn = p.func_head; fn != NULL; fn = fn->next) {
                    if (fn->is_defined && fn->body != NULL) {
                        unused_fn_walk_stmt(fn->body, fn, used, p.func_count);
                    }
                }
                for (const ZeusFunc *fn = p.func_head; fn != NULL; fn = fn->next) {
                    if (fn->is_defined && fn->is_static && !fn->is_inline && !fn->is_unused &&
                        !fn->is_constructor && !fn->is_destructor && !fn->force_emit &&
                        (fn->origin_flags & ZEUS_FILE_SYSTEM) == 0u &&
                        fn->id < p.func_count && used[fn->id] == 0u) {
                        (void)zeus_diag_warnf(p.diags, ZEUS_WARN_UNUSED_FUNCTION, "unused-function",
                                              fn->loc, "unused function '%s'",
                                              fn->name.ptr != NULL ? fn->name.ptr : "");
                    }
                }
                free(used);
            }
        }
    }

    if (out_stream_ok != NULL) {
        *out_stream_ok = use_stream && p.stream_active && !p.had_error &&
                         (allow_globals || p.global_count == 0u);
    }

    out_prog->funcs = p.func_head;
    out_prog->func_count = p.func_count;
    out_prog->globals = p.global_head;
    out_prog->global_count = p.global_count;
    out_prog->type_decls = p.type_decl_head;
    out_prog->enum_decls = p.enum_decl_head;
    out_prog->safec = p.safec_prog;
    return !p.had_error && diags->error_count == start_errors;
}

bool zeus_parse_streaming_chunked(ZeusTokenList *tokens, const ZeusTarget *target,
                                 ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                                 ZeusFastEmitFuncCb cb, void *cb_ud,
                                 ZeusChunkRefillCb refill_cb, void *refill_ud,
                                 bool allow_globals, bool *out_stream_ok, ZeusProgram *out_prog) {
    return zeus_parse_impl(tokens, target, arena, interner, diags,
                          cb, cb_ud, refill_cb, refill_ud, allow_globals, false, false, false,
                          out_stream_ok, out_prog);
}

bool zeus_parse_streaming(const ZeusTokenList *tokens, const ZeusTarget *target,
                         ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                         ZeusFastEmitFuncCb cb, void *cb_ud, bool allow_globals,
                         bool *out_stream_ok, ZeusProgram *out_prog) {
    ZeusTokenList tmp = *tokens;
    return zeus_parse_impl(&tmp, target, arena, interner, diags,
                          cb, cb_ud, NULL, NULL, allow_globals, false, false, false,
                          out_stream_ok, out_prog);
}

bool zeus_parse(const ZeusTokenList *tokens, const ZeusTarget *target,
               ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
               ZeusProgram *out_prog) {
    ZeusTokenList tmp = *tokens;
    return zeus_parse_impl(&tmp, target, arena, interner, diags,
                          NULL, NULL, NULL, NULL, false, false, false, false, NULL, out_prog);
}

bool zeus_parse_ex(const ZeusTokenList *tokens, const ZeusTarget *target,
                  ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                  bool safec_mode, ZeusProgram *out_prog) {
    ZeusTokenList tmp = *tokens;
    return zeus_parse_impl(&tmp, target, arena, interner, diags,
                          NULL, NULL, NULL, NULL, false, safec_mode, false, false, NULL, out_prog);
}

bool zeus_parse_std(const ZeusTokenList *tokens, const ZeusTarget *target,
                   ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                   bool safec_mode, bool c23_mode, ZeusProgram *out_prog) {
    ZeusTokenList tmp = *tokens;
    return zeus_parse_impl(&tmp, target, arena, interner, diags,
                          NULL, NULL, NULL, NULL, false, safec_mode, c23_mode, false, NULL, out_prog);
}

bool zeus_parse_ide(const ZeusTokenList *tokens, const ZeusTarget *target,
                   ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                   bool safec_mode, bool c23_mode, ZeusProgram *out_prog) {
    ZeusTokenList tmp = *tokens;
    return zeus_parse_impl(&tmp, target, arena, interner, diags,
                          NULL, NULL, NULL, NULL, false, safec_mode, c23_mode, true, NULL, out_prog);
}

static void dump_indent(FILE *out, int depth) {
    for (int i = 0; i < depth; i++) {
        fputs("  ", out);
    }
}

static void dump_stmt(const ZeusStmt *st, FILE *out, int depth) {
    if (st == NULL) {
        return;
    }
    dump_indent(out, depth);
    switch (st->kind) {
        case STMT_EMPTY: fputs("EmptyStmt\n", out); break;
        case STMT_ASM_BARRIER: fprintf(out, "AsmBarrier(kind=%u)\n", (unsigned)st->asm_barrier.kind); break;
        case STMT_ASM_CPUID: fputs("AsmCpuid\n", out); break;
        case STMT_EXPR: fputs("ExprStmt\n", out); break;
        case STMT_VAR_DECL:
            fprintf(out, "VarDecl %s (id=%u, size=%llu)\n",
                    st->var_decl.var->name.ptr, st->var_decl.var->id,
                    (unsigned long long)st->var_decl.var->type->size);
            break;
        case STMT_RETURN: fputs("ReturnStmt\n", out); break;
        case STMT_BREAK: fputs("BreakStmt\n", out); break;
        case STMT_CONTINUE: fputs("ContinueStmt\n", out); break;
        case STMT_GOTO: fprintf(out, "GotoStmt %s\n", st->goto_stmt.target.ptr); break;
        case STMT_GOTO_EXPR: fputs("GotoExprStmt\n", out); break;
        case STMT_LABEL:
            fprintf(out, "Label %s:\n", st->label_stmt.name.ptr);
            dump_stmt(st->label_stmt.body, out, depth + 1);
            break;
        case STMT_SWITCH:
            fputs("SwitchStmt\n", out);
            dump_stmt(st->switch_stmt.body, out, depth + 1);
            break;
        case STMT_CASE:
            fprintf(out, "Case %lld:\n", (long long)st->case_stmt.value);
            dump_stmt(st->case_stmt.body, out, depth + 1);
            break;
        case STMT_DEFAULT:
            fputs("Default:\n", out);
            dump_stmt(st->case_stmt.body, out, depth + 1);
            break;
        case STMT_IF:
            fputs("IfStmt\n", out);
            dump_stmt(st->if_stmt.then_stmt, out, depth + 1);
            if (st->if_stmt.else_stmt != NULL) {
                dump_stmt(st->if_stmt.else_stmt, out, depth + 1);
            }
            break;
        case STMT_WHILE:
            fputs("WhileStmt\n", out);
            dump_stmt(st->loop.body, out, depth + 1);
            break;
        case STMT_DO_WHILE:
            fputs("DoWhileStmt\n", out);
            dump_stmt(st->loop.body, out, depth + 1);
            break;
        case STMT_FOR:
            fputs("ForStmt\n", out);
            dump_stmt(st->for_stmt.body, out, depth + 1);
            break;
        case STMT_BLOCK:
            fputs("Block\n", out);
            for (const ZeusStmt *c = st->block.first; c != NULL; c = c->next) {
                dump_stmt(c, out, depth + 1);
            }
            break;
    }
}

void zeus_ast_dump(const ZeusProgram *prog, FILE *out) {
    ZEUS_ASSERT(prog != NULL && out != NULL);
    for (const ZeusGlobal *g = prog->globals; g != NULL; g = g->next) {
        fprintf(out, "Global %s (size=%llu, align=%u, static=%d, extern=%d)\n",
                g->name.ptr, (unsigned long long)g->type->size, g->type->align,
                g->is_static ? 1 : 0, g->is_extern ? 1 : 0);
    }
    for (const ZeusFunc *fn = prog->funcs; fn != NULL; fn = fn->next) {
        fprintf(out, "Func %s (params=%u, locals=%u, defined=%d, variadic=%d)\n",
                fn->name.ptr, fn->param_count, fn->local_count,
                fn->is_defined ? 1 : 0, fn->type->is_variadic ? 1 : 0);
        if (fn->body != NULL) {
            dump_stmt(fn->body, out, 1);
        }
    }
}
