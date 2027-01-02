#include "frontend/parser_internal.h"

static ZeusStmt *parse_stmt(Parser *p);
static ZeusStmt *parse_stmt_ex(Parser *p, bool allow_label_before_decl);

static int64_t convert_switch_case_val(int64_t val, const ZeusType *ctrl_ty) {
    if (ctrl_ty == NULL || !zeus_type_is_integer(ctrl_ty)) {
        return val;
    }
    uint64_t u = (uint64_t)val;
    if (ctrl_ty->kind == TY_BOOL) {
        return (u != 0u) ? 1 : 0;
    }
    if (ctrl_ty->size == 1u) {
        return ctrl_ty->is_unsigned ? (int64_t)(uint8_t)u : (int64_t)(int8_t)(uint8_t)u;
    }
    if (ctrl_ty->size == 2u) {
        return ctrl_ty->is_unsigned ? (int64_t)(uint16_t)u : (int64_t)(int16_t)(uint16_t)u;
    }
    if (ctrl_ty->size == 4u) {
        return ctrl_ty->is_unsigned ? (int64_t)(uint32_t)u : (int64_t)(int32_t)(uint32_t)u;
    }
    return val;
}

static inline uint32_t switch_val_hash(uint64_t v) {
    v ^= v >> 33;
    v *= UINT64_C(0xff51afd7ed558ccd);
    v ^= v >> 33;
    v *= UINT64_C(0xc4ceb9fe1a85ec53);
    v ^= v >> 33;
    return (uint32_t)v;
}

static bool switch_set_grow(SwitchCaseSet *set, uint32_t new_cap) {
    int64_t *nv = (int64_t *)malloc((size_t)new_cap * sizeof(int64_t));
    uint8_t *nu = (uint8_t *)calloc((size_t)new_cap, sizeof(uint8_t));
    if (nv == NULL || nu == NULL) {
        free(nv);
        free(nu);
        return false;
    }
    uint32_t mask = new_cap - 1u;
    if (set->ht_cap > 0u) {
        for (uint32_t i = 0u; i < set->ht_cap; i++) {
            if (set->ht_used[i] != 0u) {
                uint32_t slot = switch_val_hash((uint64_t)set->ht_vals[i]) & mask;
                while (nu[slot] != 0u) { slot = (slot + 1u) & mask; }
                nv[slot] = set->ht_vals[i];
                nu[slot] = 1u;
            }
        }
        free(set->ht_vals);
        free(set->ht_used);
    } else if (set->stmt != NULL) {
        for (const ZeusSwitchCase *c = set->stmt->switch_stmt.cases; c != NULL; c = c->next) {
            if (c->is_default) { continue; }
            uint32_t slot = switch_val_hash((uint64_t)c->value) & mask;
            while (nu[slot] != 0u) {
                if (nv[slot] == c->value) { break; }
                slot = (slot + 1u) & mask;
            }
            if (nu[slot] == 0u) {
                nv[slot] = c->value;
                nu[slot] = 1u;
            }
        }
    }
    set->ht_vals = nv;
    set->ht_used = nu;
    set->ht_cap = new_cap;
    return true;
}

static bool switch_set_check_and_insert(SwitchCaseSet *set, int64_t cval) {
    if (set->ht_cap == 0u && set->case_count >= 32u) {
        (void)switch_set_grow(set, 128u);
    }
    if (set->ht_cap > 0u) {
        if ((set->case_count + 1u) * 2u >= set->ht_cap && set->ht_cap <= (UINT32_MAX / 2u)) {
            (void)switch_set_grow(set, set->ht_cap * 2u);
        }
        if (set->case_count + 1u < set->ht_cap) {
            uint32_t mask = set->ht_cap - 1u;
            uint32_t slot = switch_val_hash((uint64_t)cval) & mask;
            while (set->ht_used[slot] != 0u) {
                if (set->ht_vals[slot] == cval) {
                    return true;
                }
                slot = (slot + 1u) & mask;
            }
            set->ht_vals[slot] = cval;
            set->ht_used[slot] = 1u;
            set->case_count++;
            return false;
        }
    }
    if (set->stmt != NULL) {
        for (const ZeusSwitchCase *c = set->stmt->switch_stmt.cases; c != NULL; c = c->next) {
            if (!c->is_default && c->value == cval) {
                return true;
            }
        }
    }
    set->case_count++;
    return false;
}


bool is_auto_inferred_type(const Parser *p, const ZeusType *ty) {
    return p->c23_mode && ty != NULL && (ty == p->ty_auto || ty->canon == p->ty_auto);
}

ZeusInit *parse_auto_inferred_init(Parser *p, ZeusSourceLoc loc, ZeusType **io_ty) {
    ZeusType *orig = *io_ty;
    ZeusExpr *ie = decay_expr(p, parse_assign(p));
    ZeusType *inf = (ie != NULL && ie->type != NULL) ? unqual_type(p, ie->type) : p->ty_int;
    if (inf->kind == TY_VOID) {
        parse_error(p, loc, "cannot deduce 'auto' type from 'void' expression");
        inf = p->ty_int;
    }
    if (orig != NULL && (orig->is_const || orig->is_volatile || orig->is_restrict || orig->is_atomic)) {
        inf = clone_type(p->arena, inf);
        inf->is_const |= orig->is_const;
        inf->is_volatile |= orig->is_volatile;
        inf->is_restrict |= orig->is_restrict;
        inf->is_atomic |= orig->is_atomic;
    }
    *io_ty = inf;
    ZeusInit *init = ZEUS_ARENA_NEW(p->arena, ZeusInit);
    init->kind = INIT_EXPR;
    init->type = inf;
    init->loc = loc;
    init->expr = ie;
    return init;
}

static bool init_is_constexpr_valid(const ZeusInit *init) {
    if (init == NULL) { return false; }
    if (init->kind == INIT_STR) { return true; }
    if (init->kind == INIT_EXPR) {
        return init->expr != NULL && zeus_expr_is_constant(init->expr);
    }
    if (init->kind == INIT_LIST) {
        for (const ZeusInitItem *it = init->items; it != NULL; it = it->next) {
            if (!init_is_constexpr_valid(it->value)) { return false; }
        }
        return true;
    }
    return false;
}

void record_const_metadata(Parser *p, ZeusSourceLoc loc, bool is_constexpr,
                                  const ZeusType *ty, const ZeusInit *init,
                                  ZeusVar *var, ZeusGlobal *g) {
    if (is_constexpr) {
        if (init == NULL || !init_is_constexpr_valid(init)) {
            parse_error(p, loc, "constexpr variable must be initialized by a constant expression");
            return;
        }
        if (var != NULL) { var->is_constexpr = true; }
        if (g != NULL) { g->is_constexpr = true; }
    }
    if (ty == NULL || init == NULL) {
        return;
    }
    /* Unwrap single-element braced scalar initializer `{ 42 }` */
    const ZeusInit *eff = init;
    if (eff->kind == INIT_LIST && eff->items != NULL && eff->items->next == NULL &&
        eff->items->value != NULL && eff->items->value->kind == INIT_EXPR &&
        zeus_type_is_scalar(ty)) {
        eff = eff->items->value;
    }
    if (eff->kind != INIT_EXPR || eff->expr == NULL) {
        return;
    }
    if (((ty->is_const && !ty->is_volatile) || is_constexpr) && zeus_type_is_integer(ty)) {
        int64_t cv = 0;
        if (zeus_eval_const_int_ex(eff->expr, NULL, !is_constexpr, &cv)) {
            if (is_constexpr) {
                const ZeusExpr *raw_e = eff->expr;
                if (raw_e->kind == EXPR_CAST && raw_e->cast.is_implicit && raw_e->cast.operand != NULL) {
                    raw_e = raw_e->cast.operand;
                }
                int64_t raw_cv = cv;
                bool raw_u = (raw_e->type != NULL && raw_e->type->is_unsigned);
                if (zeus_type_is_integer(raw_e->type) &&
                    zeus_eval_const_int_ex(raw_e, NULL, false, &raw_cv) &&
                    !int_fits_type(raw_cv, raw_u, ty)) {
                    parse_error(p, loc, "constexpr initializer value is not representable in target type");
                }
            }
            if (var != NULL) {
                var->has_const_val = true;
                var->const_val = (uint64_t)cv;
                var->const_is_unsigned = ty->is_unsigned;
            }
            if (g != NULL) {
                g->has_const_val = true;
                g->const_val = (uint64_t)cv;
                g->const_is_unsigned = ty->is_unsigned;
            }
        }
    } else if (is_constexpr && zeus_type_is_float(ty)) {
        double fv = 0.0;
        if (zeus_eval_const_f64(eff->expr, NULL, &fv)) {
            if (var != NULL) {
                var->has_const_fval = true;
                var->const_fval = fv;
            }
            if (g != NULL) {
                g->has_const_fval = true;
                g->const_fval = fv;
            }
        }
    }
}

static ZeusStmt *parse_local_decl(Parser *p, bool consume_semi) {
    DeclSpec ds;
    if (!parse_decl_spec(p, &ds)) {
        return NULL;
    }

    /* Tag-only declaration like `struct S { int x; };` or `enum { A = 1 };` */
    if (peek(p)->kind == TOK_SEMI) {
        if (consume_semi) { (void)advance(p); }
        return NULL;
    }

    ZeusStmt *first = NULL;
    ZeusStmt *last = NULL;

    for (;;) {
        ZeusSourceLoc dloc = tok_loc(p, peek(p));
        uint8_t dorigin = cur_token_origin(p, peek(p));
        ZeusStr name = {NULL, 0u, 0u};
        ZeusType *vty = parse_declarator(p, ds.type, &name, NULL, NULL, false);
        ParsedAttrs lattrs;
        init_parsed_attrs(p, &lattrs);
        lattrs.is_transparent_union = ds.is_transparent_union;
        if (p->safec_mode && ds.sc.has_any) {
            lattrs.sc = ds.sc;
        }
        for (;;) {
            bool got = parse_safec_bounds_quals(p, p->safec_mode ? &lattrs.sc : NULL);
            size_t before = p->pos;
            parse_attributes_ext(p, &lattrs);
            if (!got && p->pos == before) { break; }
        }
        ZeusStr asm_name = parse_optional_asm_label(p);
        for (;;) {
            bool got = parse_safec_bounds_quals(p, p->safec_mode ? &lattrs.sc : NULL);
            size_t before = p->pos;
            parse_attributes_ext(p, &lattrs);
            if (!got && p->pos == before) { break; }
        }
        if (lattrs.vec_attr_kind != 0u) {
            vty = make_vector_type(p, vty, lattrs.vec_attr_kind,
                                   lattrs.vec_attr_val, lattrs.vec_attr_loc);
        }
        if (lattrs.is_transparent_union && vty != NULL && vty->kind == TY_UNION &&
            !vty->is_transparent_union) {
            vty = clone_type(p->arena, vty);
            vty->is_transparent_union = true;
        }
        if (p->safec_mode && lattrs.sc.has_any && vty != NULL && vty->kind == TY_PTR) {
            if (lattrs.sc.bounds_kind != SC_BND_DEFAULT ||
                lattrs.sc.ptr_kind != SC_PTR_DEFAULT ||
                lattrs.sc.nullability != SC_NULL_UNSPEC ||
                lattrs.sc.is_send || lattrs.sc.is_zeroed ||
                lattrs.sc.is_until_next_call || lattrs.sc.is_noescape ||
                lattrs.sc.is_null_terminated) {
                vty = clone_type(p->arena, vty);
                (void)safec_clone_type_meta(p->arena, vty);
                safec_apply_attrs_to_type(p, vty, &lattrs.sc);
            }
        }
        if (p->safec_mode && vty != NULL && vty->safec != NULL &&
            vty->safec->bounds_tok_start < vty->safec->bounds_tok_end &&
            vty->safec->bounds_expr == NULL) {
            vty->safec->bounds_expr = safec_resolve_expr_range(
                p, vty->safec->bounds_tok_start, vty->safec->bounds_tok_end);
        }

        if (ds.has_alignas && vty->kind != TY_FUNC &&
            ds.alignas_explicit > 0u && ds.alignas_explicit < vty->align) {
            parse_error(p, dloc, "_Alignas alignment is less than minimum alignment");
        }
        uint32_t local_align = ds.alignas_val > lattrs.align ? ds.alignas_val : lattrs.align;
        if (local_align > vty->align) {
            vty = clone_type(p->arena, vty);
            vty->align = local_align;
        }

        if (ds.is_typedef) {
            if (name.ptr != NULL) {
                define_typedef(p, name, vty, dloc);
            }
        } else if (vty->kind == TY_FUNC) {
            if (ds.is_constexpr) {
                parse_error(p, dloc, "'constexpr' cannot be applied to functions");
            }
            if (is_auto_inferred_type(p, ds.type)) {
                parse_error(p, dloc, "'auto' cannot be combined with a function declarator");
            }
            if (ds.is_tls) {
                parse_error(p, dloc, "_Thread_local is not allowed on function declarations");
            }
            if (ds.has_alignas) {
                parse_error(p, dloc, "_Alignas cannot be applied to functions");
            }
            /* Block-scope extern function declaration (shadows outer locals in current block) */
            if (p->stream_active && !p->stream_allow_globals) { p->stream_active = false; }
            if (name.ptr != NULL) {
                ZeusFunc *fn = lookup_func(p, name);
                if (fn == NULL) {
                    fn = ZEUS_ARENA_NEW(p->decl_arena, ZeusFunc);
                    fn->id = p->func_count;
                    fn->name = name;
                    fn->asm_name = asm_name;
                    fn->type = (p->arena != p->decl_arena)
                                   ? clone_type_deep(p->decl_arena, vty)
                                   : vty;
                    fn->loc = dloc;
                    fn->is_extern = true;
                    fn->is_warn_unused = ds.is_warn_unused || lattrs.is_warn_unused;
                    if (p->func_tail == NULL) { p->func_head = fn; p->func_tail = fn; }
                    else { p->func_tail->next = fn; p->func_tail = fn; }
                    p->func_count++;
                    ptrmap_put(p->decl_arena, &p->func_map, name, fn);
                } else if (ds.is_warn_unused || lattrs.is_warn_unused) {
                    fn->is_warn_unused = true;
                }
                ScopeVar *sv = ZEUS_ARENA_NEW(p->arena, ScopeVar);
                sv->func = fn;
                push_local_scope_var(p, sv, name);
            }
        } else if (name.ptr != NULL) {
            bool ds_is_auto_inf = is_auto_inferred_type(p, ds.type);
            bool is_auto_inf = is_auto_inferred_type(p, vty);
            if (ds_is_auto_inf && !is_auto_inf) {
                parse_error(p, dloc, "cannot combine 'auto' type deduction with pointer or array declarator");
            }
            if (!is_auto_inf && !ds.is_extern && vty->kind == TY_VOID) {
                parse_error(p, dloc, "variable has incomplete type 'void'");
            }
            if (!ds.is_extern) {
                for (const ScopeVar *sv = p->local_var_buckets[name.hash & (PARSER_LOCAL_BUCKETS - 1u)];
                     sv != NULL && sv->scope == p->cur_scope; sv = sv->hash_next) {
                    if (sv->var != NULL && sv->name_ptr == name.ptr) {
                        zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, dloc,
                                       "redefinition of '%s'", name.ptr);
                        p->had_error = true;
                        break;
                    }
                }
            }
            /* C23 6.7.1p12: 'auto' declarator enters scope AFTER its initializer so `auto x = x;` works */
            ZeusInit *pre_auto_init = NULL;
            if (is_auto_inf) {
                if (match(p, TOK_ASSIGN)) {
                    pre_auto_init = parse_auto_inferred_init(p, dloc, &vty);
                } else {
                    parse_error(p, dloc, "'auto' variable requires an initializer");
                    vty = p->ty_int;
                }
            }
            /* C11 6.2.1p7: normal declarator enters scope before its own initializer */
            if (ds.is_static || ds.is_extern) {
                ZeusStr sym_name = name;
                if (ds.is_static) {
                    char buf[128];
                    (void)snprintf(buf, sizeof(buf), "%s.%s.%u",
                                   p->cur_func->name.ptr, name.ptr, p->anon_counter++);
                    sym_name = zeus_intern(p->interner, buf);
                } else if (asm_name.ptr != NULL) {
                    sym_name = asm_name;
                }
                ZeusGlobal *g = add_global(p, sym_name, vty, dloc, ds.is_static, ds.is_extern,
                                          ds.is_tls, false);
                g->origin_flags = dorigin;
                ZeusVar *var = declare_local_var(p, name, vty, dloc, false, 0u);
                var->is_unused_attr = ds.is_unused || lattrs.is_unused;
                var->origin_flags = dorigin;
                var->static_global = g;
                if (p->safec_mode && lattrs.sc.has_any) {
                    safec_apply_attrs_to_decl(p, &g->safec, &lattrs.sc, dloc, dorigin);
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
                    if (g->safec != NULL) {
                        /* Resolve static-local lock order refs only when already in local scope
                         * (e.g. an earlier static local); defer forward file-scope globals to
                         * safec_resolve_global_lock_orders() at end of TU. */
                        ZeusSafeCExprItem *lists[2] = {
                            g->safec->acquired_before_locks,
                            g->safec->acquired_after_locks
                        };
                        for (uint32_t li = 0u; li < 2u; li++) {
                            for (ZeusSafeCExprItem *it = lists[li]; it != NULL; it = it->next) {
                                if (it->expr != NULL || it->tok_start >= it->tok_end) { continue; }
                                uint32_t ti = it->tok_start;
                                while (ti < it->tok_end && p->tokens[ti].kind == TOK_AMP) { ti++; }
                                if (ti < it->tok_end && p->tokens[ti].kind == TOK_IDENT &&
                                    lookup_var_or_global(p, p->tokens[ti].text) != NULL) {
                                    it->expr = safec_resolve_expr_range(p, it->tok_start, it->tok_end);
                                }
                            }
                        }
                    }
                    safec_apply_attrs_to_decl(p, &var->safec, &lattrs.sc, dloc, dorigin);
                }
                if (is_auto_inf) {
                    g->init = pre_auto_init;
                    g->is_defined = true;
                    if (pre_auto_init != NULL) {
                        record_const_metadata(p, dloc, ds.is_constexpr, vty, g->init, var, g);
                    }
                } else if (match(p, TOK_ASSIGN)) {
                    if (vty->kind == TY_ARRAY && vty->is_incomplete) {
                        vty = clone_type(p->decl_arena, vty);
                        g->type = vty;
                        var->type = vty;
                    }
                    g->init = parse_initializer(p, vty);
                    g->is_defined = true;
                    record_const_metadata(p, dloc, ds.is_constexpr, vty, g->init, var, g);
                } else if (ds.is_constexpr) {
                    parse_error(p, dloc, "constexpr variable requires an initializer");
                } else if (!ds.is_extern && vty->is_incomplete) {
                    parse_error(p, dloc, "variable has incomplete type");
                }
            } else {
                if (ds.is_tls) {
                    parse_error(p, dloc, "block-scope _Thread_local variable must be static or extern");
                }
                ZeusVar *var = declare_local_var(p, name, vty, dloc, false, 0u);
                var->is_register = ds.is_register;
                var->is_unused_attr = ds.is_unused || lattrs.is_unused;
                var->origin_flags = dorigin;
                if (p->safec_mode && lattrs.sc.has_any) {
                    safec_apply_attrs_to_decl(p, &var->safec, &lattrs.sc, dloc, dorigin);
                }
                ZeusInit *init = NULL;
                if (is_auto_inf) {
                    init = pre_auto_init;
                    if (init != NULL) {
                        record_const_metadata(p, dloc, ds.is_constexpr, vty, init, var, NULL);
                    }
                } else if (match(p, TOK_ASSIGN)) {
                    if (vty->kind == TY_ARRAY && vty->is_incomplete) {
                        vty = clone_type(p->arena, vty);
                        var->type = vty;
                    }
                    init = parse_initializer(p, vty);
                    record_const_metadata(p, dloc, ds.is_constexpr, vty, init, var, NULL);
                } else if (ds.is_constexpr) {
                    parse_error(p, dloc, "constexpr variable requires an initializer");
                } else if (vty->is_incomplete) {
                    parse_error(p, dloc, "variable has incomplete type");
                }
                ZeusStmt *st = ZEUS_ARENA_NEW(p->arena, ZeusStmt);
                st->kind = STMT_VAR_DECL;
                st->unsafe_region_id = UINT32_MAX;
                if (p->safec_mode && lattrs.sc.is_unsafe) {
                    st->safec_flags |= SC_STMT_UNSAFE;
                    st->unsafe_region_id = var->safec != NULL ? var->safec->unsafe_region_id : UINT32_MAX;
                }
                st->loc = dloc;
                st->var_decl.var = var;
                st->var_decl.init = init;
                if (first == NULL) { first = st; last = st; }
                else { last->next = st; last = st; }
            }
        }

        if (!match(p, TOK_COMMA)) {
            break;
        }
        if (is_auto_inferred_type(p, ds.type)) {
            parse_error(p, dloc, "'auto' declaration cannot declare multiple variables");
        }
    }

    if (consume_semi) {
        (void)expect(p, TOK_SEMI, "';'");
    }
    return first;
}

ZeusStmt *parse_block(Parser *p) {
    ZeusSourceLoc loc = tok_loc(p, peek(p));
    (void)expect(p, TOK_LBRACE, "'{'");

    ZeusStmt *blk = ZEUS_ARENA_NEW(p->arena, ZeusStmt);
    blk->kind = STMT_BLOCK;
    blk->loc = loc;

    push_scope(p);
    ZeusStmt *tail = NULL;

    while (peek(p)->kind != TOK_RBRACE && peek(p)->kind != TOK_EOF) {
        if (peek(p)->kind == TOK_PRAGMA_PACK) {
            apply_pragma_pack(p);
            continue;
        }
        if (peek(p)->kind == TOK_PRAGMA_SAFEC) {
            apply_pragma_safec(p);
            continue;
        }
        if (peek(p)->kind == TOK_PRAGMA_VIS) {
            apply_pragma_vis(p);
            continue;
        }
        if (peek(p)->kind == TOK_KW_STATIC_ASSERT) {
            parse_static_assert(p);
            continue;
        }
        ZeusStmt *item = NULL;
        /* Distinguish label `ident:` from typedef declaration `typedef_name x;` */
        bool is_label = (peek(p)->kind == TOK_IDENT && peek_at(p, 1u)->kind == TOK_COLON);
        if (!is_label && is_typename_start(p, peek(p))) {
            item = parse_local_decl(p, true);
        } else {
            item = parse_stmt_ex(p, true);
        }
        if (item != NULL) {
            if (blk->block.first == NULL) { blk->block.first = item; }
            else { tail->next = item; }
            tail = item;
            while (tail->next != NULL) { tail = tail->next; }
        }
        if (zeus_diag_limit_reached(p->diags)) {
            break;
        }
    }

    pop_scope(p);
    (void)expect(p, TOK_RBRACE, "'}'");
    return blk;
}

static ZeusStmt *parse_label_body(Parser *p, bool allow_label_before_decl) {
    /* ISO C23 N2508: inside a compound statement, a label (ident:, case:, default:)
     * may immediately precede a declaration, _Static_assert, or closing '}'.
     * Lower the label's body to STMT_EMPTY so parse_block parses the following item
     * directly in the enclosing block's scope. */
    bool next_is_label = (peek(p)->kind == TOK_IDENT && peek_at(p, 1u)->kind == TOK_COLON);
    bool next_is_decl = (!next_is_label && is_typename_start(p, peek(p)));
    if (allow_label_before_decl &&
        (peek(p)->kind == TOK_RBRACE || peek(p)->kind == TOK_KW_STATIC_ASSERT || next_is_decl)) {
        ZeusStmt *empty = ZEUS_ARENA_NEW(p->arena, ZeusStmt);
        empty->kind = STMT_EMPTY;
        empty->unsafe_region_id = UINT32_MAX;
        empty->loc = tok_loc(p, peek(p));
        return empty;
    }
    if (!allow_label_before_decl && next_is_decl) {
        parse_error(p, tok_loc(p, peek(p)),
                    "a declaration cannot follow a label outside a compound statement");
    }
    return parse_stmt_ex(p, allow_label_before_decl);
}

static ZeusStmt *parse_stmt(Parser *p) {
    return parse_stmt_ex(p, false);
}

static ZeusStmt *parse_stmt_ex(Parser *p, bool allow_label_before_decl) {
    while (peek(p)->kind == TOK_PRAGMA_PACK || peek(p)->kind == TOK_PRAGMA_SAFEC ||
           peek(p)->kind == TOK_PRAGMA_VIS) {
        if (peek(p)->kind == TOK_PRAGMA_PACK) { apply_pragma_pack(p); }
        else if (peek(p)->kind == TOK_PRAGMA_VIS) { apply_pragma_vis(p); }
        else { apply_pragma_safec(p); }
    }
    ZeusSourceLoc loc = tok_loc(p, peek(p));
    uint8_t stmt_origin = cur_token_origin(p, peek(p));
    bool stmt_is_unsafe = false;
    uint32_t stmt_unsafe_id = UINT32_MAX;
    uint32_t saved_unsafe_region = p->cur_unsafe_region;
    if ((peek(p)->kind == TOK_LBRACKET && peek_at(p, 1u)->kind == TOK_LBRACKET) ||
        (peek(p)->kind == TOK_IDENT &&
         (tok_is_ident_str(peek(p), "__attribute__") ||
          tok_is_ident_str(peek(p), "__attribute")))) {
        ParsedAttrs sattrs;
        init_parsed_attrs(p, &sattrs);
        parse_attributes_ext(p, &sattrs);
        if (p->safec_mode && sattrs.sc.is_unsafe) {
            stmt_is_unsafe = true;
            const char *rkind = (peek(p)->kind == TOK_LBRACE) ? "block" : "stmt";
            stmt_unsafe_id = safec_add_unsafe_region(p, loc, rkind, stmt_origin);
            p->cur_unsafe_region = stmt_unsafe_id;
        } else if (p->safec_mode && sattrs.sc.has_unknown_attr) {
            safec_add_notice(p, sattrs.sc.unknown_attr_loc, sattrs.sc.unknown_attr_name,
                             1u, stmt_origin);
        }
    }
    if (!enter_depth(p)) {
        p->cur_unsafe_region = saved_unsafe_region;
        ZeusStmt *empty = ZEUS_ARENA_NEW(p->arena, ZeusStmt);
        empty->kind = STMT_EMPTY;
        empty->unsafe_region_id = UINT32_MAX;
        empty->loc = loc;
        return empty;
    }

    ZeusStmt *st = NULL;
    if (peek(p)->kind == TOK_LBRACE) {
        st = parse_block(p);
    } else if (match(p, TOK_SEMI)) {
        st = ZEUS_ARENA_NEW(p->arena, ZeusStmt);
        st->kind = STMT_EMPTY;
        st->loc = loc;
    } else if (tok_is_ident_str(peek(p), "__asm__") || tok_is_ident_str(peek(p), "__asm") ||
               (tok_is_ident_str(peek(p), "asm") &&
                (peek_at(p, 1u)->kind == TOK_LPAREN ||
                 peek_at(p, 1u)->kind == TOK_KW_VOLATILE ||
                 tok_is_ident_str(peek_at(p, 1u), "__volatile__") ||
                 tok_is_ident_str(peek_at(p, 1u), "__volatile") ||
                 peek_at(p, 1u)->kind == TOK_KW_GOTO ||
                 peek_at(p, 1u)->kind == TOK_KW_INLINE))) {
        const ZeusToken *asm_tok = advance(p);
        bool is_vol = false;
        while (peek(p)->kind == TOK_KW_VOLATILE ||
               tok_is_ident_str(peek(p), "__volatile__") ||
               tok_is_ident_str(peek(p), "__volatile") ||
               peek(p)->kind == TOK_KW_GOTO ||
               peek(p)->kind == TOK_KW_INLINE ||
               tok_is_ident_str(peek(p), "__inline__")) {
            if (peek(p)->kind == TOK_KW_VOLATILE ||
                tok_is_ident_str(peek(p), "__volatile__") ||
                tok_is_ident_str(peek(p), "__volatile")) {
                is_vol = true;
            }
            (void)advance(p);
        }
        bool has_mem_clobber = false;
        bool has_hw_fence = false;
        bool has_yield_hint = false;
        bool has_nop = false;
        bool has_cpuid = false;
        bool tpl_empty = true;
        ZeusExpr *cpuid_in_a = NULL;
        ZeusExpr *cpuid_in_c = NULL;
        ZeusExpr *cpuid_out_a = NULL;
        ZeusExpr *cpuid_out_b = NULL;
        ZeusExpr *cpuid_out_c = NULL;
        ZeusExpr *cpuid_out_d = NULL;
        char cpuid_out_regs[8];
        uint32_t cpuid_out_cnt = 0u;
        const char *crc_builtin = NULL;
        bool crc_invalid = false;
        uint32_t crc_tpl_count = 0u;
        bool crc_expect_inout = false;
        ZeusExpr *crc_out = NULL;
        uint32_t crc_out_cnt = 0u;
        bool crc_inout = false;
        ZeusExpr *crc_in[2] = {NULL, NULL};
        uint32_t crc_in_cnt = 0u;
        if (match(p, TOK_LPAREN)) {
            int depth = 1;
            int colon_sec = 0; /* 0=template, 1=outputs, 2=inputs, 3=clobbers */
            while (peek(p)->kind != TOK_EOF && depth > 0) {
                if (crc_builtin != NULL && depth == 1 && (colon_sec == 1 || colon_sec == 2) &&
                    peek(p)->kind == TOK_STR_LIT) {
                    const ZeusToken *ct = advance(p);
                    const char *cs = ct->text.ptr != NULL ? ct->text.ptr : "";
                    size_t clen = ct->text.len;
                    if (clen >= 2u && cs[0] == '"' && cs[clen - 1u] == '"') {
                        cs++;
                        clen -= 2u;
                    }
                    bool is_inout = false;
                    for (size_t ci = 0u; ci < clen; ci++) {
                        if (cs[ci] == '+') { is_inout = true; }
                    }
                    ZeusExpr *op_e = NULL;
                    if (match(p, TOK_LPAREN)) {
                        op_e = parse_expr(p);
                        (void)expect(p, TOK_RPAREN, "')'");
                    }
                    if (colon_sec == 1) {
                        if (crc_out_cnt == 0u) {
                            crc_out = op_e;
                            crc_inout = is_inout;
                        }
                        crc_out_cnt++;
                    } else {
                        if (crc_in_cnt < 2u) {
                            crc_in[crc_in_cnt] = op_e;
                        }
                        crc_in_cnt++;
                    }
                    continue;
                }
                if (has_cpuid && depth == 1 && (colon_sec == 1 || colon_sec == 2) &&
                    peek(p)->kind == TOK_STR_LIT) {
                    const ZeusToken *ct = advance(p);
                    const char *cs = ct->text.ptr != NULL ? ct->text.ptr : "";
                    size_t clen = ct->text.len;
                    if (clen >= 2u && cs[0] == '"' && cs[clen - 1u] == '"') {
                        cs++;
                        clen -= 2u;
                    }
                    char regc = 0;
                    bool is_inout = false;
                    for (size_t ci = 0u; ci < clen; ci++) {
                        if (cs[ci] == '+') { is_inout = true; }
                        else if (cs[ci] == 'a' || cs[ci] == 'b' ||
                                 cs[ci] == 'c' || cs[ci] == 'd') {
                            regc = cs[ci];
                        } else if (colon_sec == 2 && cs[ci] >= '0' && cs[ci] <= '7') {
                            uint32_t oi = (uint32_t)(cs[ci] - '0');
                            if (oi < cpuid_out_cnt) { regc = cpuid_out_regs[oi]; }
                        }
                    }
                    ZeusExpr *op_e = NULL;
                    if (match(p, TOK_LPAREN)) {
                        op_e = parse_expr(p);
                        (void)expect(p, TOK_RPAREN, "')'");
                    }
                    if (colon_sec == 1) {
                        if (cpuid_out_cnt < 8u) { cpuid_out_regs[cpuid_out_cnt++] = regc; }
                        if (regc == 'a') { cpuid_out_a = op_e; if (is_inout) { cpuid_in_a = op_e; } }
                        else if (regc == 'b') { cpuid_out_b = op_e; }
                        else if (regc == 'c') { cpuid_out_c = op_e; if (is_inout) { cpuid_in_c = op_e; } }
                        else if (regc == 'd') { cpuid_out_d = op_e; }
                    } else {
                        if (regc == 'a') { cpuid_in_a = op_e; }
                        else if (regc == 'c') { cpuid_in_c = op_e; }
                    }
                    continue;
                }
                const ZeusToken *at = advance(p);
                if (at->kind == TOK_LPAREN) { depth++; }
                else if (at->kind == TOK_RPAREN) { depth--; }
                else if (depth == 1 && at->kind == TOK_COLON) {
                    colon_sec++;
                } else if (depth == 1 && at->kind == TOK_STR_LIT) {
                    const char *s = at->text.ptr != NULL ? at->text.ptr : "";
                    size_t slen = at->text.len;
                    /* Strip surrounding quotes if present in raw token text */
                    if (slen >= 2u && s[0] == '"' && s[slen - 1u] == '"') {
                        s++;
                        slen -= 2u;
                    }
                    if (colon_sec == 0) {
                        bool tok_nonempty = false;
                        for (size_t i = 0u; i < slen; i++) {
                            if (s[i] != ' ' && s[i] != '\t' && s[i] != '\n' && s[i] != '\r') {
                                tpl_empty = false;
                                tok_nonempty = true;
                                break;
                            }
                        }
                        if (tok_nonempty) {
                            crc_tpl_count++;
                            if (crc_tpl_count > 1u) {
                                crc_builtin = NULL;
                                crc_invalid = true;
                            }
                        }
                        if (slen >= 3u) {
                            char tmp[64];
                            size_t n = slen < 63u ? slen : 63u;
                            for (size_t i = 0u; i < n; i++) {
                                char c = s[i];
                                tmp[i] = (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
                            }
                            tmp[n] = '\0';
                            const char *tp = tmp;
                            while (*tp == ' ' || *tp == '\t') { tp++; }
                            if (strstr(tmp, "dmb") != NULL || strstr(tmp, "dsb") != NULL ||
                                strstr(tmp, "mfence") != NULL || strstr(tmp, "sfence") != NULL ||
                                strstr(tmp, "lfence") != NULL) {
                                has_hw_fence = true;
                            } else if (strstr(tmp, "yield") != NULL || strstr(tmp, "pause") != NULL ||
                                       strstr(tmp, "rep; nop") != NULL || strstr(tmp, "rep;nop") != NULL ||
                                       strstr(tmp, "isb") != NULL) {
                                has_yield_hint = true;
                            } else if (strcmp(tp, "cpuid") == 0) {
                                has_cpuid = true;
                            } else if (p->target->arch == ZEUS_ARCH_ARM64 &&
                                       !crc_invalid && crc_tpl_count == 1u &&
                                       slen < sizeof(tmp) &&
                                       strncmp(tp, "crc32", 5u) == 0) {
                                const char *m = tp + 5;
                                const char *cand = NULL;
                                const char *ops = NULL;
                                if (strncmp(m, "b ", 2u) == 0 || strncmp(m, "b\t", 2u) == 0) {
                                    cand = "__builtin_arm_crc32b"; ops = m + 2;
                                } else if (strncmp(m, "h ", 2u) == 0 || strncmp(m, "h\t", 2u) == 0) {
                                    cand = "__builtin_arm_crc32h"; ops = m + 2;
                                } else if (strncmp(m, "w ", 2u) == 0 || strncmp(m, "w\t", 2u) == 0) {
                                    cand = "__builtin_arm_crc32w"; ops = m + 2;
                                } else if (strncmp(m, "x ", 2u) == 0 || strncmp(m, "x\t", 2u) == 0) {
                                    cand = "__builtin_arm_crc32d"; ops = m + 2;
                                } else if (strncmp(m, "cb ", 3u) == 0 || strncmp(m, "cb\t", 3u) == 0) {
                                    cand = "__builtin_arm_crc32cb"; ops = m + 3;
                                } else if (strncmp(m, "ch ", 3u) == 0 || strncmp(m, "ch\t", 3u) == 0) {
                                    cand = "__builtin_arm_crc32ch"; ops = m + 3;
                                } else if (strncmp(m, "cw ", 3u) == 0 || strncmp(m, "cw\t", 3u) == 0) {
                                    cand = "__builtin_arm_crc32cw"; ops = m + 3;
                                } else if (strncmp(m, "cx ", 3u) == 0 || strncmp(m, "cx\t", 3u) == 0) {
                                    cand = "__builtin_arm_crc32cd"; ops = m + 3;
                                }
                                if (cand != NULL && ops != NULL) {
                                    int op_idx[3] = {-1, -1, -1};
                                    bool ops_ok = true;
                                    for (int k = 0; k < 3; k++) {
                                        while (*ops == ' ' || *ops == '\t') { ops++; }
                                        if (*ops != '%') { ops_ok = false; break; }
                                        ops++;
                                        if (*ops == 'w' || *ops == 'x') { ops++; }
                                        if (*ops < '0' || *ops > '2') { ops_ok = false; break; }
                                        op_idx[k] = (int)(*ops - '0');
                                        ops++;
                                        while (*ops == ' ' || *ops == '\t') { ops++; }
                                        if (k < 2) {
                                            if (*ops != ',') { ops_ok = false; break; }
                                            ops++;
                                        }
                                    }
                                    while (ops_ok && (*ops == ' ' || *ops == '\t' ||
                                                      *ops == '\n' || *ops == '\r')) {
                                        ops++;
                                    }
                                    if (ops_ok && *ops == '\0' && op_idx[0] == 0) {
                                        if (op_idx[1] == 0 && op_idx[2] == 1) {
                                            crc_builtin = cand;
                                            crc_expect_inout = true;
                                        } else if (op_idx[1] == 1 && op_idx[2] == 2) {
                                            crc_builtin = cand;
                                            crc_expect_inout = false;
                                        }
                                    }
                                }
                            } else if (!crc_invalid && crc_tpl_count == 1u &&
                                       (strcmp(tp, "nop") == 0 ||
                                        strstr(tmp, "prfm") != NULL ||
                                        strstr(tmp, "prefetch") != NULL)) {
                                has_nop = true;
                            }
                        }
                    } else if (colon_sec == 3) {
                        if (slen == 6u && memcmp(s, "memory", 6u) == 0) {
                            has_mem_clobber = true;
                        }
                    }
                }
            }
        }
        (void)match(p, TOK_SEMI);
        bool has_crc_asm = (!crc_invalid && crc_builtin != NULL && crc_tpl_count == 1u &&
                            crc_out_cnt == 1u && crc_out != NULL &&
                            ((crc_expect_inout && crc_inout && crc_in_cnt == 1u &&
                              crc_in[0] != NULL && crc_out->kind == EXPR_VAR) ||
                             (!crc_expect_inout && !crc_inout && crc_in_cnt == 2u &&
                              crc_in[0] != NULL && crc_in[1] != NULL)));
        if (!tpl_empty && !has_hw_fence && !has_yield_hint && !has_nop && !has_cpuid && !has_crc_asm &&
            (cur_token_origin(p, asm_tok) & ZEUS_FILE_SYSTEM) == 0u) {
            parse_error(p, loc, "unsupported inline assembly instruction");
        }
        st = ZEUS_ARENA_NEW(p->arena, ZeusStmt);
        st->loc = loc;
        if (has_crc_asm) {
            ZeusStr cname = zeus_intern(p->interner, crc_builtin);
            ZeusFunc *cfn = lookup_func(p, cname);
            if (cfn == NULL) {
                ZeusType *fty = ZEUS_ARENA_NEW(p->decl_arena, ZeusType);
                fty->kind = TY_FUNC;
                fty->ret = p->ty_uint;
                fty->param_types = ZEUS_ARENA_NEW_ARRAY(p->decl_arena, ZeusType *, 2u);
                fty->param_types[0] = p->ty_uint;
                bool is64 = (crc_builtin[strlen(crc_builtin) - 1u] == 'd');
                fty->param_types[1] = is64 ? p->ty_ullong : p->ty_uint;
                fty->param_count = 2u;
                cfn = ZEUS_ARENA_NEW(p->decl_arena, ZeusFunc);
                cfn->id = p->func_count;
                cfn->name = cname;
                cfn->type = fty;
                cfn->is_extern = true;
                if (p->func_tail == NULL) { p->func_head = cfn; p->func_tail = cfn; }
                else { p->func_tail->next = cfn; p->func_tail = cfn; }
                p->func_count++;
                ptrmap_put(p->decl_arena, &p->func_map, cname, cfn);
            }
            ZeusExpr *fref = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
            fref->kind = EXPR_FUNC_REF;
            fref->type = cfn->type;
            fref->loc = loc;
            fref->func_ref = cfn;
            ZeusExpr *call = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
            call->kind = EXPR_CALL;
            call->type = p->ty_uint;
            call->loc = loc;
            call->call.callee = fref;
            call->call.arg_count = 2u;
            call->call.args = ZEUS_ARENA_NEW_ARRAY(p->arena, ZeusExpr *, 2u);
            ZeusExpr *crc_arg0 = crc_in[0];
            if (crc_inout) {
                ZeusExpr *vcopy = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
                *vcopy = *crc_out;
                crc_arg0 = vcopy;
            }
            call->call.args[0] = crc_arg0;
            call->call.args[1] = crc_inout ? crc_in[0] : crc_in[1];
            ZeusExpr *rhs = (crc_out->type != NULL) ? make_cast(p, call, crc_out->type) : call;
            ZeusExpr *asgn = ZEUS_ARENA_NEW(p->arena, ZeusExpr);
            asgn->kind = EXPR_ASSIGN;
            asgn->type = (crc_out->type != NULL) ? crc_out->type : p->ty_uint;
            asgn->loc = loc;
            asgn->assign.lhs = crc_out;
            asgn->assign.rhs = rhs;
            st->kind = STMT_EXPR;
            st->expr = asgn;
        } else if (has_cpuid) {
            st->kind = STMT_ASM_CPUID;
            ZeusAsmCpuid *cp = ZEUS_ARENA_NEW(p->arena, ZeusAsmCpuid);
            cp->in_eax = cpuid_in_a;
            cp->in_ecx = cpuid_in_c;
            cp->out_eax = cpuid_out_a;
            cp->out_ebx = cpuid_out_b;
            cp->out_ecx = cpuid_out_c;
            cp->out_edx = cpuid_out_d;
            st->asm_cpuid = cp;
        } else if (has_hw_fence) {
            st->kind = STMT_ASM_BARRIER;
            st->asm_barrier.kind = 1u; /* hardware full memory barrier */
        } else if (has_yield_hint) {
            st->kind = STMT_ASM_BARRIER;
            st->asm_barrier.kind = 2u; /* cpu yield / pause hint + compiler barrier */
        } else if (has_mem_clobber || (is_vol && tpl_empty)) {
            st->kind = STMT_ASM_BARRIER;
            st->asm_barrier.kind = 0u; /* compiler memory barrier */
        } else {
            st->kind = STMT_EMPTY;
        }
    } else if (peek(p)->kind == TOK_IDENT && peek_at(p, 1u)->kind == TOK_COLON) {
        ZeusStr lname = advance(p)->text;
        (void)advance(p); /* ':' */
        LabelRec *rec = find_or_add_label(p, lname, loc);
        if (rec->defined) {
            zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, loc, "duplicate label '%s'", lname.ptr);
            p->had_error = true;
        }
        rec->defined = true;
        st = ZEUS_ARENA_NEW(p->arena, ZeusStmt);
        st->kind = STMT_LABEL;
        st->loc = loc;
        st->label_stmt.name = lname;
        st->label_stmt.body = parse_label_body(p, allow_label_before_decl);
    } else if (match(p, TOK_KW_GOTO)) {
        if (match(p, TOK_STAR)) {
            ZeusExpr *target = decay_expr(p, parse_expr(p));
            if (p->cur_func != NULL) {
                p->cur_func->has_computed_goto = true;
            }
            st = ZEUS_ARENA_NEW(p->arena, ZeusStmt);
            st->kind = STMT_GOTO_EXPR;
            st->loc = loc;
            st->goto_expr.target = target;
        } else if (peek(p)->kind != TOK_IDENT) {
            parse_error(p, tok_loc(p, peek(p)), "expected label name after 'goto'");
        } else {
            ZeusStr target = advance(p)->text;
            LabelRec *rec = find_or_add_label(p, target, loc);
            rec->used = true;
            st = ZEUS_ARENA_NEW(p->arena, ZeusStmt);
            st->kind = STMT_GOTO;
            st->loc = loc;
            st->goto_stmt.target = target;
        }
        (void)expect(p, TOK_SEMI, "';'");
    } else if (match(p, TOK_KW_SWITCH)) {
        push_scope(p);
        (void)expect(p, TOK_LPAREN, "'('");
        ZeusExpr *cond = decay_expr(p, parse_expr(p));
        if (zeus_type_is_integer(cond->type)) {
            cond = make_cast(p, cond, expr_promoted_type(p, cond));
        } else {
            parse_error(p, loc, "switch quantity not an integer");
        }
        (void)expect(p, TOK_RPAREN, "')'");
        st = ZEUS_ARENA_NEW(p->arena, ZeusStmt);
        st->kind = STMT_SWITCH;
        st->loc = loc;
        st->switch_stmt.cond = cond;
        SwitchCaseSet sw_set;
        memset(&sw_set, 0, sizeof(sw_set));
        sw_set.stmt = st;
        sw_set.prev = p->cur_switch_set;
        ZeusStmt *prev_sw = p->cur_switch;
        p->cur_switch = st;
        p->cur_switch_set = &sw_set;
        p->switch_depth++;
        st->switch_stmt.body = parse_stmt(p);
        p->switch_depth--;
        p->cur_switch = prev_sw;
        p->cur_switch_set = sw_set.prev;
        free(sw_set.ht_vals);
        free(sw_set.ht_used);
        pop_scope(p);
    } else if (match(p, TOK_KW_CASE)) {
        int64_t cval = 0;
        (void)parse_const_int_expr(p, &cval);
        (void)expect(p, TOK_COLON, "':'");
        if (p->cur_switch != NULL && p->cur_switch->switch_stmt.cond != NULL) {
            cval = convert_switch_case_val(cval, p->cur_switch->switch_stmt.cond->type);
        }
        st = ZEUS_ARENA_NEW(p->arena, ZeusStmt);
        st->kind = STMT_CASE;
        st->loc = loc;
        st->case_stmt.value = cval;
        if (p->cur_switch == NULL) {
            parse_error(p, loc, "'case' label not within a switch statement");
        } else {
            bool is_dup = false;
            if (p->cur_switch_set != NULL && p->cur_switch_set->stmt == p->cur_switch) {
                is_dup = switch_set_check_and_insert(p->cur_switch_set, cval);
            } else {
                for (const ZeusSwitchCase *c = p->cur_switch->switch_stmt.cases; c != NULL; c = c->next) {
                    if (!c->is_default && c->value == cval) {
                        is_dup = true;
                        break;
                    }
                }
            }
            if (is_dup) {
                const ZeusType *cty = p->cur_switch->switch_stmt.cond != NULL
                                          ? p->cur_switch->switch_stmt.cond->type
                                          : NULL;
                if (cty != NULL && cty->is_unsigned) {
                    zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, loc,
                                   "duplicate case value %llu", (unsigned long long)(uint64_t)cval);
                } else {
                    zeus_diag_emitf(p->diags, ZEUS_DIAG_ERROR, loc,
                                   "duplicate case value %lld", (long long)cval);
                }
                p->had_error = true;
            }
            ZeusSwitchCase *sc = ZEUS_ARENA_NEW(p->arena, ZeusSwitchCase);
            sc->value = cval;
            sc->case_stmt = st;
            sc->next = p->cur_switch->switch_stmt.cases;
            p->cur_switch->switch_stmt.cases = sc;
        }
        st->case_stmt.body = parse_label_body(p, allow_label_before_decl);
    } else if (match(p, TOK_KW_DEFAULT)) {
        (void)expect(p, TOK_COLON, "':'");
        st = ZEUS_ARENA_NEW(p->arena, ZeusStmt);
        st->kind = STMT_DEFAULT;
        st->loc = loc;
        if (p->cur_switch == NULL) {
            parse_error(p, loc, "'default' label not within a switch statement");
        } else if (p->cur_switch->switch_stmt.has_default) {
            parse_error(p, loc, "multiple 'default' labels in one switch");
        } else {
            p->cur_switch->switch_stmt.has_default = true;
            ZeusSwitchCase *sc = ZEUS_ARENA_NEW(p->arena, ZeusSwitchCase);
            sc->is_default = true;
            sc->case_stmt = st;
            sc->next = p->cur_switch->switch_stmt.cases;
            p->cur_switch->switch_stmt.cases = sc;
        }
        st->case_stmt.body = parse_label_body(p, allow_label_before_decl);
    } else if (match(p, TOK_KW_IF)) {
        /* Parse flat `if (...) ... else if (...) ... else ...` chains iteratively so
         * large generated decision ladders never hit `parse_depth` or C stack limits. */
        ZeusStmt *first_if = NULL;
        ZeusStmt *cur_if = NULL;
        uint32_t cur_if_tok = (uint32_t)(p->pos - 1u);
        ZeusSourceLoc cur_loc = loc;
        for (;;) {
            push_scope(p);
            (void)expect(p, TOK_LPAREN, "'('");
            ZeusExpr *cond = decay_expr(p, parse_expr(p));
            if (!zeus_type_is_scalar(cond->type)) {
                parse_error(p, cur_loc, "controlling expression requires scalar type");
            }
            (void)expect(p, TOK_RPAREN, "')'");
            push_scope(p);
            uint32_t then_start = (uint32_t)p->pos;
            ZeusStmt *then_s = parse_stmt(p);
            uint32_t then_end = (uint32_t)p->pos;
            pop_scope(p);

            ZeusStmt *node = ZEUS_ARENA_NEW(p->arena, ZeusStmt);
            node->kind = STMT_IF;
            node->loc = cur_loc;
            node->unsafe_region_id = UINT32_MAX;
            node->if_stmt.cond = cond;
            node->if_stmt.then_stmt = then_s;
            node->if_stmt.else_stmt = NULL;
            if (first_if == NULL) {
                first_if = node;
            } else {
                cur_if->if_stmt.else_stmt = node;
            }
            cur_if = node;

            if (!match(p, TOK_KW_ELSE)) {
                pop_scope(p);
                break;
            }
            if (match(p, TOK_KW_IF)) {
                pop_scope(p);
                cur_if_tok = (uint32_t)(p->pos - 1u);
                cur_loc = tok_loc(p, &p->tokens[cur_if_tok]);
                continue;
            }
            push_scope(p);
            uint32_t else_start = (uint32_t)p->pos;
            ZeusStmt *else_s = parse_stmt(p);
            uint32_t else_end = (uint32_t)p->pos;
            pop_scope(p);
            pop_scope(p);
            cur_if->if_stmt.else_stmt = else_s;
            if (else_s != NULL && !p->had_error) {
                parser_check_duplicated_if(p, cur_if_tok, then_start, then_end,
                                           else_start, else_end, cur_loc, then_s, else_s);
            }
            break;
        }
        st = first_if;
    } else if (match(p, TOK_KW_WHILE)) {
        push_scope(p);
        (void)expect(p, TOK_LPAREN, "'('");
        ZeusExpr *cond = decay_expr(p, parse_expr(p));
        if (!zeus_type_is_scalar(cond->type)) {
            parse_error(p, loc, "controlling expression requires scalar type");
        }
        (void)expect(p, TOK_RPAREN, "')'");
        p->loop_depth++;
        ZeusStmt *body = parse_stmt(p);
        p->loop_depth--;
        pop_scope(p);
        st = ZEUS_ARENA_NEW(p->arena, ZeusStmt);
        st->kind = STMT_WHILE;
        st->loc = loc;
        st->loop.cond = cond;
        st->loop.body = body;
    } else if (match(p, TOK_KW_DO)) {
        push_scope(p);
        p->loop_depth++;
        ZeusStmt *body = parse_stmt(p);
        p->loop_depth--;
        (void)expect(p, TOK_KW_WHILE, "'while'");
        (void)expect(p, TOK_LPAREN, "'('");
        ZeusExpr *cond = decay_expr(p, parse_expr(p));
        if (!zeus_type_is_scalar(cond->type)) {
            parse_error(p, loc, "controlling expression requires scalar type");
        }
        (void)expect(p, TOK_RPAREN, "')'");
        (void)expect(p, TOK_SEMI, "';'");
        pop_scope(p);
        st = ZEUS_ARENA_NEW(p->arena, ZeusStmt);
        st->kind = STMT_DO_WHILE;
        st->loc = loc;
        st->loop.cond = cond;
        st->loop.body = body;
    } else if (match(p, TOK_KW_FOR)) {
        (void)expect(p, TOK_LPAREN, "'('");
        push_scope(p);
        ZeusStmt *init = NULL;
        if (!match(p, TOK_SEMI)) {
            if (is_typename_start(p, peek(p))) {
                init = parse_local_decl(p, true);
            } else {
                ZeusExpr *e = parse_expr(p);
                parser_check_discarded_result(p, e);
                (void)expect(p, TOK_SEMI, "';'");
                init = ZEUS_ARENA_NEW(p->arena, ZeusStmt);
                init->kind = STMT_EXPR;
                init->loc = e->loc;
                init->expr = e;
            }
        }
        ZeusExpr *cond = peek(p)->kind != TOK_SEMI ? decay_expr(p, parse_expr(p)) : NULL;
        if (cond != NULL && !zeus_type_is_scalar(cond->type)) {
            parse_error(p, loc, "controlling expression requires scalar type");
        }
        (void)expect(p, TOK_SEMI, "';'");
        ZeusExpr *post = peek(p)->kind != TOK_RPAREN ? parse_expr(p) : NULL;
        if (post != NULL) {
            parser_check_discarded_result(p, post);
        }
        (void)expect(p, TOK_RPAREN, "')'");
        p->loop_depth++;
        ZeusStmt *body = parse_stmt(p);
        p->loop_depth--;
        pop_scope(p);

        st = ZEUS_ARENA_NEW(p->arena, ZeusStmt);
        st->kind = STMT_FOR;
        st->loc = loc;
        st->for_stmt.init = init;
        st->for_stmt.cond = cond;
        st->for_stmt.post = post;
        st->for_stmt.body = body;
    } else if (match(p, TOK_KW_RETURN)) {
        ZeusExpr *val = NULL;
        if (peek(p)->kind != TOK_SEMI) {
            val = decay_expr(p, parse_expr(p));
            if (p->cur_func->type->ret->kind == TY_VOID) {
                parse_error(p, loc, "void function should not return a value");
            } else {
                check_assign_types(p, loc, p->cur_func->type->ret, val->type, val);
                if (zeus_type_is_scalar(p->cur_func->type->ret)) {
                    val = make_cast(p, val, p->cur_func->type->ret);
                }
            }
        } else if (p->cur_func->type->ret->kind != TY_VOID) {
            parse_error(p, loc, "non-void function must return a value");
        }
        (void)expect(p, TOK_SEMI, "';'");
        st = ZEUS_ARENA_NEW(p->arena, ZeusStmt);
        st->kind = STMT_RETURN;
        st->loc = loc;
        st->ret.value = val;
    } else if (match(p, TOK_KW_BREAK)) {
        if (p->loop_depth == 0u && p->switch_depth == 0u) {
            parse_error(p, loc, "'break' statement not within a loop or switch");
        }
        (void)expect(p, TOK_SEMI, "';'");
        st = ZEUS_ARENA_NEW(p->arena, ZeusStmt);
        st->kind = STMT_BREAK;
        st->loc = loc;
    } else if (match(p, TOK_KW_CONTINUE)) {
        if (p->loop_depth == 0u) {
            parse_error(p, loc, "'continue' statement not within a loop");
        }
        (void)expect(p, TOK_SEMI, "';'");
        st = ZEUS_ARENA_NEW(p->arena, ZeusStmt);
        st->kind = STMT_CONTINUE;
        st->loc = loc;
    } else {
        ZeusExpr *e = parse_expr(p);
        parser_check_discarded_result(p, e);
        (void)expect(p, TOK_SEMI, "';'");
        st = ZEUS_ARENA_NEW(p->arena, ZeusStmt);
        st->kind = STMT_EXPR;
        st->loc = loc;
        st->expr = e;
    }

    if (st != NULL) {
        if (stmt_is_unsafe) {
            st->safec_flags |= SC_STMT_UNSAFE;
            st->unsafe_region_id = stmt_unsafe_id;
        } else {
            st->unsafe_region_id = UINT32_MAX;
        }
    }
    p->cur_unsafe_region = saved_unsafe_region;
    leave_depth(p);
    return st;
}

/* =========================================================================
 * Opt-in User-Code Warning Engine (-Wall / -Wextra / -W*)
 * ========================================================================= */

typedef struct WarnState {
    Parser *p;
    uint32_t flags;
    uint32_t local_count;
    uint8_t *used;  /* 0 = unused, 1 = used */
    uint8_t *init;  /* 0 = uninit, 1 = init, 2 = already warned */
    uint32_t *init_undo;
    uint8_t *init_undo_val;
    uint32_t init_undo_len;
    uint32_t init_undo_cap;
    bool uncertain_cfg;
} WarnState;

static void warn_set_init(WarnState *ws, uint32_t id, uint8_t val) {
    if (id >= ws->local_count || ws->init[id] != 0u || val == 0u) {
        if (id < ws->local_count && val != 0u) { ws->init[id] = val; }
        return;
    }
    ws->init[id] = val;
    if (ws->init_undo_len >= ws->init_undo_cap) {
        uint32_t nc = ws->init_undo_cap != 0u ? ws->init_undo_cap * 2u : 64u;
        uint32_t *nu = (uint32_t *)realloc(ws->init_undo, sizeof(uint32_t) * nc);
        uint8_t *nv = (uint8_t *)realloc(ws->init_undo_val, nc);
        if (nu != NULL) { ws->init_undo = nu; }
        if (nv != NULL) { ws->init_undo_val = nv; }
        if (nu == NULL || nv == NULL) { return; }
        ws->init_undo_cap = nc;
    }
    ws->init_undo[ws->init_undo_len] = id;
    ws->init_undo_val[ws->init_undo_len] = val;
    ws->init_undo_len++;
}

static void warn_walk_expr(WarnState *ws, const ZeusExpr *e);
static void warn_walk_stmt(WarnState *ws, const ZeusStmt *st);
static void warn_walk_init(WarnState *ws, const ZeusInit *init, const ZeusType *target_ty);

static bool warn_expr_is_nonneg(const ZeusExpr *e) {
    if (e == NULL) { return false; }
    while (e->kind == EXPR_CAST && e->cast.is_implicit) { e = e->cast.operand; }
    if (e->kind == EXPR_INT_LIT) {
        return e->type == NULL || e->type->is_unsigned || (int64_t)e->int_val >= 0;
    }
    if (e->type != NULL && e->type->is_unsigned) { return true; }
    int64_t cv = 0;
    if (zeus_eval_const_int(e, NULL, &cv)) {
        return cv >= 0;
    }
    if (e->kind == EXPR_TERNARY) {
        return warn_expr_is_nonneg(e->ternary.then_expr) &&
               warn_expr_is_nonneg(e->ternary.else_expr);
    }
    if (e->kind == EXPR_MEMBER && e->member.field != NULL &&
        e->member.field->type != NULL && e->member.field->type->is_unsigned) {
        return true;
    }
    if (e->kind == EXPR_UNARY && e->unary.op == UN_POS) {
        return warn_expr_is_nonneg(e->unary.operand);
    }
    if (e->kind == EXPR_BINARY) {
        if (e->binary.op == BIN_BITAND) {
            return warn_expr_is_nonneg(e->binary.lhs) || warn_expr_is_nonneg(e->binary.rhs);
        }
        if (e->binary.op == BIN_BITOR || e->binary.op == BIN_BITXOR) {
            return warn_expr_is_nonneg(e->binary.lhs) && warn_expr_is_nonneg(e->binary.rhs);
        }
        if (e->binary.op == BIN_SHR) {
            return warn_expr_is_nonneg(e->binary.lhs);
        }
    }
    return false;
}

static bool warn_expr_is_const_lit(const ZeusExpr *e) {
    if (e == NULL) { return false; }
    if (e->kind == EXPR_INT_LIT || e->kind == EXPR_FLOAT_LIT) { return true; }
    if (e->kind == EXPR_UNARY && (e->unary.op == UN_NEG || e->unary.op == UN_POS ||
                                  e->unary.op == UN_BITNOT || e->unary.op == UN_LOGNOT)) {
        return warn_expr_is_const_lit(e->unary.operand);
    }
    return false;
}

static bool warn_eval_const_i64(const ZeusExpr *e, int64_t *out, uint32_t depth) {
    if (e == NULL || depth > 16u) { return false; }
    if (e->kind == EXPR_INT_LIT) {
        *out = (int64_t)e->int_val;
        return true;
    }
    if (e->kind == EXPR_CAST && e->cast.operand != NULL && zeus_type_is_integer(e->type)) {
        return warn_eval_const_i64(e->cast.operand, out, depth + 1u);
    }
    if (e->kind == EXPR_UNARY) {
        int64_t v = 0;
        if (!warn_eval_const_i64(e->unary.operand, &v, depth + 1u)) { return false; }
        switch (e->unary.op) {
            case UN_POS: *out = v; return true;
            case UN_NEG: *out = (int64_t)(UINT64_C(0) - (uint64_t)v); return true;
            case UN_BITNOT: *out = (int64_t)(~(uint64_t)v); return true;
            case UN_LOGNOT: *out = (v == 0) ? 1 : 0; return true;
            default: return false;
        }
    }
    if (e->kind == EXPR_BINARY) {
        int64_t l = 0, r = 0;
        if (!warn_eval_const_i64(e->binary.lhs, &l, depth + 1u) ||
            !warn_eval_const_i64(e->binary.rhs, &r, depth + 1u)) {
            return false;
        }
        uint64_t ul = (uint64_t)l;
        uint64_t ur = (uint64_t)r;
        switch (e->binary.op) {
            case BIN_ADD: *out = (int64_t)(ul + ur); return true;
            case BIN_SUB: *out = (int64_t)(ul - ur); return true;
            case BIN_MUL: *out = (int64_t)(ul * ur); return true;
            case BIN_DIV: if (r == 0 || (l == INT64_MIN && r == -1)) { return false; } *out = l / r; return true;
            case BIN_MOD: if (r == 0 || (l == INT64_MIN && r == -1)) { return false; } *out = l % r; return true;
            case BIN_BITAND: *out = (int64_t)(ul & ur); return true;
            case BIN_BITOR: *out = (int64_t)(ul | ur); return true;
            case BIN_BITXOR: *out = (int64_t)(ul ^ ur); return true;
            case BIN_SHL: if (ur >= 64u) { return false; } *out = (int64_t)(ul << ur); return true;
            case BIN_SHR: if (ur >= 64u) { return false; } *out = (int64_t)(ul >> ur); return true;
            default: return false;
        }
    }
    return false;
}

static bool warn_val_fits_int(int64_t v, const ZeusType *dst) {
    if (dst == NULL || !zeus_type_is_integer(dst)) { return false; }
    if (dst->size >= 8u) { return true; }
    uint32_t bits = (uint32_t)(dst->size * 8u);
    if (dst->is_unsigned) {
        uint64_t max_u = (UINT64_C(1) << bits) - 1u;
        return v >= 0 && (uint64_t)v <= max_u;
    }
    int64_t min_s = -(INT64_C(1) << (bits - 1u));
    int64_t max_s = (INT64_C(1) << (bits - 1u)) - 1;
    return v >= min_s && v <= max_s;
}

static bool warn_expr_fits_int(const ZeusExpr *e, const ZeusType *dst, uint32_t depth) {
    if (e == NULL || dst == NULL || depth > 16u || !zeus_type_is_integer(dst)) { return false; }
    if (e->kind == EXPR_CAST && e->cast.is_implicit && e->cast.operand != NULL) {
        if (warn_expr_fits_int(e->cast.operand, dst, depth + 1u)) { return true; }
    }
    int64_t cv = 0;
    if (warn_eval_const_i64(e, &cv, 0u)) {
        return warn_val_fits_int(cv, dst);
    }
    if (e->kind == EXPR_MEMBER && e->member.field != NULL && e->member.field->is_bitfield) {
        uint64_t bw = e->member.field->bit_width;
        uint64_t dst_bits = dst->size * 8u;
        bool bf_unsigned = e->member.field->type != NULL && e->member.field->type->is_unsigned;
        if (bf_unsigned) {
            if (bw <= (dst->is_unsigned ? dst_bits : (dst_bits > 0u ? dst_bits - 1u : 0u))) {
                return true;
            }
        } else if (!dst->is_unsigned && bw <= dst_bits) {
            return true;
        }
    }
    if (e->type != NULL && zeus_type_is_integer(e->type) && e->type->size <= dst->size) {
        return true;
    }
    if (e->kind == EXPR_TERNARY) {
        return warn_expr_fits_int(e->ternary.then_expr, dst, depth + 1u) &&
               warn_expr_fits_int(e->ternary.else_expr, dst, depth + 1u);
    }
    if (e->kind == EXPR_BINARY) {
        if (e->binary.op == BIN_BITAND) {
            int64_t mv = 0;
            if ((warn_eval_const_i64(e->binary.rhs, &mv, 0u) && mv >= 0 && warn_val_fits_int(mv, dst)) ||
                (warn_eval_const_i64(e->binary.lhs, &mv, 0u) && mv >= 0 && warn_val_fits_int(mv, dst))) {
                return true;
            }
        } else if (e->binary.op == BIN_MOD) {
            int64_t mv = 0;
            if (warn_eval_const_i64(e->binary.rhs, &mv, 0u) && mv > 0 && warn_val_fits_int(mv - 1, dst) &&
                warn_val_fits_int(-(mv - 1), dst)) {
                return true;
            }
        } else if (e->binary.op == BIN_SHR) {
            int64_t sh = 0;
            if (warn_eval_const_i64(e->binary.rhs, &sh, 0u) && sh >= 0) {
                const ZeusExpr *lhs = e->binary.lhs;
                while (lhs != NULL && lhs->kind == EXPR_CAST && lhs->cast.is_implicit &&
                       lhs->cast.operand != NULL && lhs->cast.operand->type != NULL &&
                       zeus_type_is_integer(lhs->cast.operand->type) &&
                       lhs->type != NULL && lhs->cast.operand->type->size < lhs->type->size) {
                    lhs = lhs->cast.operand;
                }
                if (lhs != NULL && lhs->type != NULL && zeus_type_is_integer(lhs->type)) {
                    uint64_t src_bits = lhs->type->size * 8u;
                    bool src_u = lhs->type->is_unsigned;
                    if (lhs->kind == EXPR_MEMBER && lhs->member.field != NULL &&
                        lhs->member.field->is_bitfield) {
                        src_bits = lhs->member.field->bit_width;
                        src_u = lhs->member.field->type != NULL && lhs->member.field->type->is_unsigned;
                    }
                    if (src_u) {
                        uint64_t rem = ((uint64_t)sh >= src_bits) ? 0u : (src_bits - (uint64_t)sh);
                        if (rem <= dst->size * 8u - (dst->is_unsigned ? 0u : 1u)) { return true; }
                    } else if (warn_expr_fits_int(lhs, dst, depth + 1u)) {
                        return true;
                    }
                }
            }
        } else if (e->binary.op == BIN_BITOR || e->binary.op == BIN_BITXOR) {
            if (warn_expr_fits_int(e->binary.lhs, dst, depth + 1u) &&
                warn_expr_fits_int(e->binary.rhs, dst, depth + 1u)) {
                return true;
            }
        }
    }
    return false;
}

static void warn_check_conversion(WarnState *ws, const ZeusType *dst, const ZeusExpr *src,
                                  ZeusSourceLoc loc) {
    if ((ws->flags & ZEUS_WARN_CONVERSION) == 0u || dst == NULL || src == NULL || src->type == NULL) {
        return;
    }
    if (src->kind == EXPR_CAST && !src->cast.is_implicit) { return; }
    if (warn_expr_is_const_lit(src)) { return; }
    const ZeusType *st = src->type;
    if (dst->kind == TY_BOOL) { return; }
    if (zeus_type_is_integer(st) && zeus_type_is_integer(dst) && dst->size < st->size &&
        warn_expr_fits_int(src, dst, 0u)) {
        return;
    }
    if (zeus_type_is_float(st) && zeus_type_is_integer(dst)) {
        (void)zeus_diag_warnf(ws->p->diags, ZEUS_WARN_CONVERSION, "conversion", loc,
                             "implicit conversion from floating-point to integer loses precision");
    } else if (zeus_type_is_float(st) && zeus_type_is_float(dst) && dst->size < st->size) {
        (void)zeus_diag_warnf(ws->p->diags, ZEUS_WARN_CONVERSION, "conversion", loc,
                             "implicit conversion narrows floating-point value");
    } else if (zeus_type_is_integer(st) && zeus_type_is_integer(dst) && dst->size < st->size) {
        (void)zeus_diag_warnf(ws->p->diags, ZEUS_WARN_CONVERSION, "conversion", loc,
                             "implicit conversion loses integer precision: %llu-byte to %llu-byte",
                             (unsigned long long)st->size, (unsigned long long)dst->size);
    }
}

static void warn_check_format(WarnState *ws, const ZeusExpr *call) {
    if ((ws->flags & ZEUS_WARN_FORMAT) == 0u || call->call.callee == NULL) { return; }
    const ZeusExpr *cal = call->call.callee;
    if (cal->kind != EXPR_FUNC_REF || cal->func_ref == NULL || cal->func_ref->name.ptr == NULL) {
        return;
    }
    const char *fn = cal->func_ref->name.ptr;
    uint32_t fmt_idx = UINT32_MAX;
    if (strcmp(fn, "printf") == 0) { fmt_idx = 0u; }
    else if (strcmp(fn, "fprintf") == 0 || strcmp(fn, "sprintf") == 0 || strcmp(fn, "dprintf") == 0) {
        fmt_idx = 1u;
    } else if (strcmp(fn, "snprintf") == 0) { fmt_idx = 2u; }
    else { return; }

    if (fmt_idx >= call->call.arg_count) { return; }
    const ZeusExpr *fmt_e = call->call.args[fmt_idx];
    while (fmt_e != NULL && fmt_e->kind == EXPR_CAST && fmt_e->cast.is_implicit) {
        fmt_e = fmt_e->cast.operand;
    }
    if (fmt_e == NULL || fmt_e->kind != EXPR_STR_LIT || fmt_e->str_val.ptr == NULL) { return; }

    const char *s = fmt_e->str_val.ptr;
    size_t slen = fmt_e->str_val.len;
    uint32_t arg_i = fmt_idx + 1u;

    for (size_t i = 0u; i < slen; i++) {
        if (s[i] != '%') { continue; }
        i++;
        if (i >= slen) { break; }
        if (s[i] == '%') { continue; }
        while (i < slen && (s[i] == '-' || s[i] == '+' || s[i] == ' ' ||
                            s[i] == '#' || s[i] == '0' || s[i] == '\'')) { i++; }
        if (i < slen && s[i] == '*') {
            i++;
            if (arg_i >= call->call.arg_count) {
                (void)zeus_diag_warnf(ws->p->diags, ZEUS_WARN_FORMAT, "format", call->loc,
                                     "more '%%' conversions than data arguments");
                return;
            }
            arg_i++;
        } else {
            while (i < slen && s[i] >= '0' && s[i] <= '9') { i++; }
        }
        if (i < slen && s[i] == '.') {
            i++;
            if (i < slen && s[i] == '*') {
                i++;
                if (arg_i >= call->call.arg_count) {
                    (void)zeus_diag_warnf(ws->p->diags, ZEUS_WARN_FORMAT, "format", call->loc,
                                         "more '%%' conversions than data arguments");
                    return;
                }
                arg_i++;
            } else {
                while (i < slen && s[i] >= '0' && s[i] <= '9') { i++; }
            }
        }
        int len_mod = 0;
        if (i < slen) {
            if (s[i] == 'l') {
                i++;
                if (i < slen && s[i] == 'l') { i++; len_mod = 2; } else { len_mod = 1; }
            } else if (s[i] == 'h') {
                i++;
                if (i < slen && s[i] == 'h') { i++; len_mod = 5; } else { len_mod = 4; }
            } else if (s[i] == 'z') { i++; len_mod = 3; }
            else if (s[i] == 'L') { i++; len_mod = 6; }
            else if (s[i] == 'j') { i++; len_mod = 7; }
            else if (s[i] == 't') { i++; len_mod = 8; }
        }
        if (i >= slen) { break; }
        char conv = s[i];
        if (conv == 'n') { arg_i++; continue; }
        if (conv != 'd' && conv != 'i' && conv != 'u' && conv != 'o' &&
            conv != 'x' && conv != 'X' && conv != 'c' && conv != 's' &&
            conv != 'p' && conv != 'f' && conv != 'F' && conv != 'e' &&
            conv != 'E' && conv != 'g' && conv != 'G' && conv != 'a' && conv != 'A') {
            continue;
        }
        if (arg_i >= call->call.arg_count) {
            (void)zeus_diag_warnf(ws->p->diags, ZEUS_WARN_FORMAT, "format", call->loc,
                                 "more '%%' conversions than data arguments");
            return;
        }
        const ZeusExpr *ae = call->call.args[arg_i++];
        const ZeusType *at = ae->type;
        if (at == NULL) { continue; }
        if (conv == 's') {
            if (at->kind != TY_PTR ||
                (at->base != NULL && at->base->kind != TY_CHAR &&
                 at->base->kind != TY_SCHAR && at->base->kind != TY_UCHAR &&
                 at->base->kind != TY_VOID)) {
                (void)zeus_diag_warnf(ws->p->diags, ZEUS_WARN_FORMAT, "format", ae->loc,
                                     "format '%%s' expects argument of type 'char *'");
            }
        } else if (conv == 'p') {
            if (at->kind != TY_PTR) {
                (void)zeus_diag_warnf(ws->p->diags, ZEUS_WARN_FORMAT, "format", ae->loc,
                                     "format '%%p' expects pointer argument");
            }
        } else if (conv == 'f' || conv == 'F' || conv == 'e' || conv == 'E' ||
                   conv == 'g' || conv == 'G' || conv == 'a' || conv == 'A') {
            if (!zeus_type_is_float(at)) {
                (void)zeus_diag_warnf(ws->p->diags, ZEUS_WARN_FORMAT, "format", ae->loc,
                                     "format '%%%c' expects floating-point argument", conv);
            }
        } else {
            if (!zeus_type_is_integer(at)) {
                (void)zeus_diag_warnf(ws->p->diags, ZEUS_WARN_FORMAT, "format", ae->loc,
                                     "format '%%%c' expects integer argument", conv);
            } else if ((len_mod == 1 || len_mod == 2 || len_mod == 3) && at->size < 8u &&
                       ws->p->target->ptr_size == 8u &&
                       !(len_mod == 1 && ws->p->target->long_size == 4u)) {
                (void)zeus_diag_warnf(ws->p->diags, ZEUS_WARN_FORMAT, "format", ae->loc,
                                     "format specifier expects 64-bit integer argument");
            } else if (len_mod == 0 && conv != 'c' && at->size > 4u) {
                (void)zeus_diag_warnf(ws->p->diags, ZEUS_WARN_FORMAT, "format", ae->loc,
                                     "format '%%%c' expects 'int', got 64-bit integer", conv);
            }
        }
    }
    if (arg_i < call->call.arg_count) {
        (void)zeus_diag_warnf(ws->p->diags, ZEUS_WARN_FORMAT, "format", call->call.args[arg_i]->loc,
                             "data argument not used by format string");
    }
}

static void warn_mark_lvalue_written(WarnState *ws, const ZeusExpr *lhs) {
    if (lhs == NULL) { return; }
    if (lhs->kind == EXPR_VAR && lhs->var != NULL && lhs->var->id < ws->local_count) {
        ws->used[lhs->var->id] = 1u;
        warn_set_init(ws, lhs->var->id, 1u);
    } else if (lhs->kind == EXPR_MEMBER) {
        warn_mark_lvalue_written(ws, lhs->member.base);
    } else if (lhs->kind == EXPR_UNARY && lhs->unary.op == UN_DEREF) {
        warn_walk_expr(ws, lhs->unary.operand);
    } else {
        warn_walk_expr(ws, lhs);
    }
}

static void warn_walk_init(WarnState *ws, const ZeusInit *init, const ZeusType *target_ty) {
    if (init == NULL) { return; }
    if (init->kind == INIT_EXPR) {
        warn_walk_expr(ws, init->expr);
        if (target_ty != NULL && init->expr != NULL) {
            const ZeusExpr *inner = init->expr;
            if (inner->kind == EXPR_CAST && inner->cast.is_implicit) {
                warn_check_conversion(ws, target_ty, inner->cast.operand, inner->loc);
            } else {
                warn_check_conversion(ws, target_ty, inner, inner->loc);
            }
        }
    } else if (init->kind == INIT_LIST) {
        for (const ZeusInitItem *it = init->items; it != NULL; it = it->next) {
            const ZeusType *fty = (it->field != NULL) ? it->field->type
                               : ((target_ty != NULL && target_ty->kind == TY_ARRAY) ? target_ty->base : NULL);
            warn_walk_init(ws, it->value, fty);
        }
    }
}

static void warn_walk_expr(WarnState *ws, const ZeusExpr *e) {
    if (e == NULL) { return; }
    switch (e->kind) {
        case EXPR_GLOBAL:
            if (e->global != NULL && ws->p->cur_func != NULL) {
                for (const ZeusVar *lv = ws->p->cur_func->locals_head; lv != NULL; lv = lv->next_local) {
                    if (lv->static_global == e->global && lv->id < ws->local_count) {
                        ws->used[lv->id] = 1u;
                    }
                }
            }
            break;
        case EXPR_VAR:
            if (e->var != NULL && e->var->id < ws->local_count) {
                ws->used[e->var->id] = 1u;
                if (!ws->uncertain_cfg && ws->init[e->var->id] == 0u &&
                    (ws->flags & ZEUS_WARN_UNINIT) != 0u) {
                    warn_set_init(ws, e->var->id, 2u);
                    (void)zeus_diag_warnf(ws->p->diags, ZEUS_WARN_UNINIT, "uninitialized", e->loc,
                                         "variable '%s' is uninitialized when used here",
                                         e->var->name.ptr != NULL ? e->var->name.ptr : "");
                }
            }
            break;
        case EXPR_UNARY:
            if (e->unary.op == UN_ADDR && e->unary.operand != NULL) {
                warn_mark_lvalue_written(ws, e->unary.operand);
            } else {
                warn_walk_expr(ws, e->unary.operand);
            }
            break;
        case EXPR_POST_INC:
        case EXPR_POST_DEC:
            warn_walk_expr(ws, e->unary.operand);
            break;
        case EXPR_BINARY: {
            warn_walk_expr(ws, e->binary.lhs);
            warn_walk_expr(ws, e->binary.rhs);
            if ((ws->flags & ZEUS_WARN_SIGN_COMPARE) != 0u &&
                (e->binary.op == BIN_LT || e->binary.op == BIN_LE ||
                 e->binary.op == BIN_GT || e->binary.op == BIN_GE ||
                 e->binary.op == BIN_EQ || e->binary.op == BIN_NE)) {
                const ZeusExpr *l = e->binary.lhs;
                const ZeusExpr *r = e->binary.rhs;
                if (l != NULL && l->kind == EXPR_CAST && l->cast.is_implicit) { l = l->cast.operand; }
                if (r != NULL && r->kind == EXPR_CAST && r->cast.is_implicit) { r = r->cast.operand; }
                if (l != NULL && r != NULL && l->type != NULL && r->type != NULL &&
                    zeus_type_is_integer(l->type) && zeus_type_is_integer(r->type)) {
                    bool l_uns = (l->type->size >= 4u) && l->type->is_unsigned;
                    bool r_uns = (r->type->size >= 4u) && r->type->is_unsigned;
                    if (l_uns != r_uns) {
                        const ZeusExpr *signed_side = l_uns ? r : l;
                        const ZeusExpr *unsigned_side = l_uns ? l : r;
                        /* Narrow unsigned types (unsigned char/short/_Bool), unsigned bitfields,
                         * unsigned right-shifts, and non-negative bitmasks never wrap negative.
                         * For == and !=, comparing a signed value against an unsigned compile-time
                         * constant that fits in the signed type's non-negative range is also exact
                         * (negative signed values convert to >= 2^(N-1) and never falsely match). */
                        bool eq_safe = false;
                        if (e->binary.op == BIN_EQ || e->binary.op == BIN_NE) {
                            int64_t ucv = 0;
                            if (zeus_eval_const_int(unsigned_side, NULL, &ucv) && ucv >= 0) {
                                uint64_t smax = (signed_side->type->size >= 8u)
                                                    ? (uint64_t)INT64_MAX
                                                    : ((UINT64_C(1) << (signed_side->type->size * 8u - 1u)) - 1u);
                                if ((uint64_t)ucv <= smax) {
                                    eq_safe = true;
                                }
                            }
                        }
                        if (!eq_safe && !warn_expr_is_nonneg(signed_side)) {
                            (void)zeus_diag_warnf(ws->p->diags, ZEUS_WARN_SIGN_COMPARE, "sign-compare",
                                                 e->loc,
                                                 "comparison of integer expressions of different signedness");
                        }
                    }
                }
            }
            break;
        }
        case EXPR_ASSIGN:
            warn_walk_expr(ws, e->assign.rhs);
            if (e->assign.is_compound) {
                warn_walk_expr(ws, e->assign.lhs);
            } else {
                warn_mark_lvalue_written(ws, e->assign.lhs);
                if (e->assign.lhs != NULL && e->assign.rhs != NULL) {
                    const ZeusExpr *rv = e->assign.rhs;
                    if (rv->kind == EXPR_CAST && rv->cast.is_implicit) {
                        warn_check_conversion(ws, e->assign.lhs->type, rv->cast.operand, e->loc);
                    } else {
                        warn_check_conversion(ws, e->assign.lhs->type, rv, e->loc);
                    }
                }
            }
            break;
        case EXPR_TERNARY:
            warn_walk_expr(ws, e->ternary.cond);
            warn_walk_expr(ws, e->ternary.then_expr);
            warn_walk_expr(ws, e->ternary.else_expr);
            break;
        case EXPR_CAST:
            warn_walk_expr(ws, e->cast.operand);
            break;
        case EXPR_CALL: {
            warn_walk_expr(ws, e->call.callee);
            bool first_arg_is_out = false;
            if (e->call.callee != NULL && e->call.callee->kind == EXPR_FUNC_REF &&
                e->call.callee->func_ref != NULL && e->call.callee->func_ref->name.ptr != NULL) {
                const char *cn = e->call.callee->func_ref->name.ptr;
                if (strcmp(cn, "__builtin_va_start") == 0 ||
                    strcmp(cn, "__builtin_va_copy") == 0 ||
                    strcmp(cn, "__builtin_va_end") == 0) {
                    first_arg_is_out = true;
                }
            }
            for (uint32_t i = 0u; i < e->call.arg_count; i++) {
                if (i == 0u && first_arg_is_out) {
                    warn_mark_lvalue_written(ws, e->call.args[i]);
                } else {
                    warn_walk_expr(ws, e->call.args[i]);
                }
            }
            warn_check_format(ws, e);
            break;
        }
        case EXPR_COMMA:
            warn_walk_expr(ws, e->comma.lhs);
            warn_walk_expr(ws, e->comma.rhs);
            break;
        case EXPR_MEMBER:
            warn_walk_expr(ws, e->member.base);
            break;
        case EXPR_COMPOUND_LIT:
            warn_walk_init(ws, e->compound_lit.init, e->type);
            break;
        case EXPR_VA_ARG:
            warn_walk_expr(ws, e->va_arg_expr.ap);
            break;
        case EXPR_SAFEC_TAKE:
            warn_walk_expr(ws, e->safec_take.lval);
            break;
        case EXPR_SAFEC_INTRINSIC:
            warn_walk_expr(ws, e->safec_intr.arg0);
            warn_walk_expr(ws, e->safec_intr.arg1);
            warn_walk_expr(ws, e->safec_intr.arg2);
            break;
        case EXPR_STMT_EXPR:
            warn_walk_stmt(ws, e->stmt_expr.block);
            warn_walk_expr(ws, e->stmt_expr.result);
            break;
        default:
            break;
    }
}

static void warn_walk_stmt(WarnState *ws, const ZeusStmt *st) {
    for (; st != NULL; st = st->next) {
        switch (st->kind) {
            case STMT_EXPR:
                warn_walk_expr(ws, st->expr);
                break;
            case STMT_BLOCK:
                warn_walk_stmt(ws, st->block.first);
                break;
            case STMT_VAR_DECL:
                if (st->var_decl.init != NULL) {
                    warn_walk_init(ws, st->var_decl.init,
                                   st->var_decl.var != NULL ? st->var_decl.var->type : NULL);
                    if (st->var_decl.var != NULL && st->var_decl.var->id < ws->local_count) {
                        warn_set_init(ws, st->var_decl.var->id, 1u);
                    }
                }
                break;
            case STMT_IF: {
                /* O(changed_vars) undo-log join & iterative else-if chain walk */
                uint32_t chain_mark = ws->init_undo_len;
                const ZeusStmt *cur_if = st;
                for (;;) {
                    warn_walk_expr(ws, cur_if->if_stmt.cond);
                    uint32_t then_mark = ws->init_undo_len;
                    warn_walk_stmt(ws, cur_if->if_stmt.then_stmt);
                    uint32_t then_end = ws->init_undo_len;
                    /* Temporarily roll back inits from then_stmt before walking else branch */
                    for (uint32_t ui = then_mark; ui < then_end; ui++) {
                        ws->init[ws->init_undo[ui]] = 0u;
                    }
                    const ZeusStmt *els = cur_if->if_stmt.else_stmt;
                    if (els != NULL && els->kind == STMT_IF && els->next == NULL) {
                        cur_if = els;
                        continue;
                    }
                    warn_walk_stmt(ws, els);
                    break;
                }
                /* Re-apply union of all branch initializations recorded since chain_mark */
                for (uint32_t ui = chain_mark; ui < ws->init_undo_len; ui++) {
                    uint32_t vid = ws->init_undo[ui];
                    if (ws->init[vid] == 0u) {
                        ws->init[vid] = ws->init_undo_val[ui];
                    }
                }
                break;
            }
            case STMT_WHILE:
                warn_walk_expr(ws, st->loop.cond);
                {
                    bool prev_u = ws->uncertain_cfg;
                    ws->uncertain_cfg = true;
                    warn_walk_stmt(ws, st->loop.body);
                    ws->uncertain_cfg = prev_u;
                }
                break;
            case STMT_DO_WHILE:
                {
                    bool prev_u = ws->uncertain_cfg;
                    ws->uncertain_cfg = true;
                    warn_walk_stmt(ws, st->loop.body);
                    ws->uncertain_cfg = prev_u;
                }
                warn_walk_expr(ws, st->loop.cond);
                break;
            case STMT_FOR:
                warn_walk_stmt(ws, st->for_stmt.init);
                warn_walk_expr(ws, st->for_stmt.cond);
                {
                    bool prev_u = ws->uncertain_cfg;
                    ws->uncertain_cfg = true;
                    warn_walk_stmt(ws, st->for_stmt.body);
                    warn_walk_expr(ws, st->for_stmt.post);
                    ws->uncertain_cfg = prev_u;
                }
                break;
            case STMT_SWITCH:
                warn_walk_expr(ws, st->switch_stmt.cond);
                {
                    bool prev_u = ws->uncertain_cfg;
                    ws->uncertain_cfg = true;
                    warn_walk_stmt(ws, st->switch_stmt.body);
                    ws->uncertain_cfg = prev_u;
                }
                break;
            case STMT_CASE:
            case STMT_DEFAULT:
                ws->uncertain_cfg = true;
                warn_walk_stmt(ws, st->case_stmt.body);
                break;
            case STMT_LABEL:
                ws->uncertain_cfg = true;
                warn_walk_stmt(ws, st->label_stmt.body);
                break;
            case STMT_GOTO:
                ws->uncertain_cfg = true;
                break;
            case STMT_GOTO_EXPR:
                ws->uncertain_cfg = true;
                warn_walk_expr(ws, st->goto_expr.target);
                break;
            case STMT_RETURN:
                if (st->ret.value != NULL) {
                    warn_walk_expr(ws, st->ret.value);
                    const ZeusExpr *rv = st->ret.value;
                    if (rv->kind == EXPR_CAST && rv->cast.is_implicit) {
                        warn_check_conversion(ws, ws->p->cur_func->type->ret,
                                              rv->cast.operand, st->loc);
                    }
                }
                break;
            default:
                break;
        }
    }
}

static bool stmt_has_break(const ZeusStmt *st) {
    for (; st != NULL; st = st->next) {
        if (st->kind == STMT_BREAK) { return true; }
        if (st->kind == STMT_BLOCK && stmt_has_break(st->block.first)) { return true; }
        if (st->kind == STMT_IF &&
            (stmt_has_break(st->if_stmt.then_stmt) || stmt_has_break(st->if_stmt.else_stmt))) {
            return true;
        }
        if ((st->kind == STMT_LABEL && stmt_has_break(st->label_stmt.body)) ||
            ((st->kind == STMT_CASE || st->kind == STMT_DEFAULT) && stmt_has_break(st->case_stmt.body))) {
            return true;
        }
    }
    return false;
}

static bool expr_is_noreturn_call(const ZeusExpr *e) {
    if (e == NULL) { return false; }
    if (e->kind == EXPR_CALL && e->call.callee != NULL && e->call.callee->kind == EXPR_FUNC_REF &&
        e->call.callee->func_ref != NULL) {
        const ZeusFunc *cf = e->call.callee->func_ref;
        if (cf->is_noreturn) { return true; }
        if (cf->name.ptr != NULL) {
            const char *n = cf->name.ptr;
            if (strcmp(n, "exit") == 0 || strcmp(n, "_exit") == 0 || strcmp(n, "_Exit") == 0 ||
                strcmp(n, "abort") == 0 || strcmp(n, "longjmp") == 0 ||
                strcmp(n, "__builtin_unreachable") == 0 || strcmp(n, "__builtin_trap") == 0 ||
                strcmp(n, "__assert_fail") == 0 || strcmp(n, "__assert_rtn") == 0 ||
                strcmp(n, "_assert") == 0 || strcmp(n, "_wassert") == 0 ||
                strcmp(n, "luaG_runerror") == 0 || strcmp(n, "luaD_throw") == 0) {
                return true;
            }
        }
    }
    return false;
}

static bool stmt_always_returns(const ZeusStmt *st) {
    for (; st != NULL; st = st->next) {
        switch (st->kind) {
            case STMT_RETURN:
            case STMT_GOTO:
            case STMT_GOTO_EXPR:
                return true;
            case STMT_EXPR:
                if (expr_is_noreturn_call(st->expr)) { return true; }
                break;
            case STMT_BLOCK:
                if (stmt_always_returns(st->block.first)) { return true; }
                break;
            case STMT_IF: {
                const ZeusStmt *cur_if = st;
                bool all_ret = true;
                for (;;) {
                    if (cur_if->if_stmt.else_stmt == NULL ||
                        !stmt_always_returns(cur_if->if_stmt.then_stmt)) {
                        all_ret = false;
                        break;
                    }
                    const ZeusStmt *els = cur_if->if_stmt.else_stmt;
                    if (els->kind == STMT_IF && els->next == NULL) {
                        cur_if = els;
                        continue;
                    }
                    all_ret = stmt_always_returns(els);
                    break;
                }
                if (all_ret) { return true; }
                break;
            }
            case STMT_WHILE:
                if (st->loop.cond != NULL && st->loop.cond->kind == EXPR_INT_LIT &&
                    st->loop.cond->int_val != 0u && !stmt_has_break(st->loop.body)) {
                    return true;
                }
                break;
            case STMT_DO_WHILE:
                if (stmt_always_returns(st->loop.body) ||
                    (st->loop.cond != NULL && st->loop.cond->kind == EXPR_INT_LIT &&
                     st->loop.cond->int_val != 0u && !stmt_has_break(st->loop.body))) {
                    return true;
                }
                break;
            case STMT_FOR:
                if ((st->for_stmt.cond == NULL ||
                     (st->for_stmt.cond->kind == EXPR_INT_LIT && st->for_stmt.cond->int_val != 0u)) &&
                    !stmt_has_break(st->for_stmt.body)) {
                    return true;
                }
                break;
            case STMT_SWITCH:
                if (st->switch_stmt.has_default && !stmt_has_break(st->switch_stmt.body)) {
                    return true;
                }
                break;
            case STMT_LABEL:
                if (stmt_always_returns(st->label_stmt.body)) { return true; }
                break;
            default:
                break;
        }
    }
    return false;
}

static void warn_walk_safec_type(WarnState *ws, const ZeusFunc *fn, const ZeusType *ty) {
    for (const ZeusType *t = ty; t != NULL;
         t = (t->kind == TY_PTR || t->kind == TY_ARRAY || t->kind == TY_VECTOR) ? t->base : NULL) {
        if (t->safec == NULL) { continue; }
        if (t->safec->bounds_expr != NULL) {
            warn_walk_expr(ws, t->safec->bounds_expr);
        }
        if (t->safec->bounds_ref_param >= 0 &&
            (uint32_t)t->safec->bounds_ref_param < fn->param_count &&
            fn->params[t->safec->bounds_ref_param] != NULL &&
            fn->params[t->safec->bounds_ref_param]->id < ws->local_count) {
            ws->used[fn->params[t->safec->bounds_ref_param]->id] = 1u;
        }
        if (t->safec->pool_ref_param >= 0 &&
            (uint32_t)t->safec->pool_ref_param < fn->param_count &&
            fn->params[t->safec->pool_ref_param] != NULL &&
            fn->params[t->safec->pool_ref_param]->id < ws->local_count) {
            ws->used[fn->params[t->safec->pool_ref_param]->id] = 1u;
        }
    }
}

static void warn_walk_safec_expr_list(WarnState *ws, const ZeusSafeCExprItem *list) {
    for (const ZeusSafeCExprItem *it = list; it != NULL; it = it->next) {
        if (it->expr != NULL) {
            warn_walk_expr(ws, it->expr);
        }
    }
}

static void warn_walk_safec_decl(WarnState *ws, const ZeusSafeCDeclMeta *dm) {
    if (dm == NULL) { return; }
    if (dm->guarded_by_expr != NULL) { warn_walk_expr(ws, dm->guarded_by_expr); }
    if (dm->pt_guarded_by_expr != NULL) { warn_walk_expr(ws, dm->pt_guarded_by_expr); }
}

void parser_check_func_warnings(Parser *p, const ZeusFunc *fn) {
    uint32_t walk_mask = (uint32_t)ZEUS_WARN_UNUSED_VAR | (uint32_t)ZEUS_WARN_UNUSED_PARAM |
                         (uint32_t)ZEUS_WARN_UNINIT | (uint32_t)ZEUS_WARN_SHADOW |
                         (uint32_t)ZEUS_WARN_FORMAT | (uint32_t)ZEUS_WARN_RETURN_TYPE |
                         (uint32_t)ZEUS_WARN_SIGN_COMPARE | (uint32_t)ZEUS_WARN_CONVERSION;
    uint32_t active = p->diags->warn_flags & walk_mask;
    if (active == 0u || (p->diags->warn_flags & ZEUS_WARN_SUPPRESS_ALL) != 0u || fn->body == NULL) {
        return;
    }

    WarnState ws;
    memset(&ws, 0, sizeof(ws));
    ws.p = p;
    ws.flags = p->diags->warn_flags;
    ws.local_count = fn->local_count;
    if (ws.local_count > 0u) {
        ws.used = (uint8_t *)calloc(ws.local_count, 1u);
        ws.init = (uint8_t *)calloc(ws.local_count, 1u);
        if (ws.used == NULL || ws.init == NULL) {
            free(ws.used); free(ws.init);
            return;
        }
        for (uint32_t i = 0u; i < fn->param_count; i++) {
            if (fn->params[i] != NULL && fn->params[i]->id < ws.local_count) {
                ws.init[fn->params[i]->id] = 1u;
            }
        }
        for (const ZeusVar *v = fn->locals_head; v != NULL; v = v->next_local) {
            if (v->id < ws.local_count &&
                (v->static_global != NULL || (v->type != NULL && zeus_type_is_aggregate(v->type)))) {
                ws.init[v->id] = 1u;
            }
        }
    }

    warn_walk_stmt(&ws, fn->body);
    /* Safe C bounds/contract/capability annotations reference parameters & locals */
    if (fn->type != NULL) {
        warn_walk_safec_type(&ws, fn, fn->type->ret);
    }
    for (uint32_t i = 0u; i < fn->param_count; i++) {
        if (fn->params[i] != NULL) {
            warn_walk_safec_type(&ws, fn, fn->params[i]->type);
            warn_walk_safec_decl(&ws, fn->params[i]->safec);
        }
    }
    if (fn->safec != NULL) {
        warn_walk_safec_expr_list(&ws, fn->safec->pre_conds);
        warn_walk_safec_expr_list(&ws, fn->safec->post_conds);
        warn_walk_safec_expr_list(&ws, fn->safec->requires_locks);
        warn_walk_safec_expr_list(&ws, fn->safec->acquires_locks);
        warn_walk_safec_expr_list(&ws, fn->safec->releases_locks);
        warn_walk_safec_expr_list(&ws, fn->safec->excludes_locks);
    }
    for (const ZeusVar *v = fn->locals_head; v != NULL; v = v->next_local) {
        warn_walk_safec_type(&ws, fn, v->type);
        warn_walk_safec_decl(&ws, v->safec);
        if (v->static_global != NULL && v->static_global->init != NULL) {
            warn_walk_init(&ws, v->static_global->init, v->type);
        }
    }

    if ((ws.flags & ZEUS_WARN_UNUSED_VAR) != 0u) {
        for (const ZeusVar *v = fn->locals_head; v != NULL; v = v->next_local) {
            if (v->id < ws.local_count && ws.used[v->id] == 0u && !v->is_unused_attr &&
                v->name.ptr != NULL && v->name.ptr[0] != '_' && v->name.ptr[0] != '.') {
                (void)zeus_diag_warnf(p->diags, ZEUS_WARN_UNUSED_VAR, "unused-variable", v->loc,
                                     "unused variable '%s'", v->name.ptr);
            }
        }
    }
    if ((ws.flags & ZEUS_WARN_UNUSED_PARAM) != 0u) {
        for (uint32_t i = 0u; i < fn->param_count; i++) {
            const ZeusVar *v = fn->params[i];
            if (v != NULL && v->id < ws.local_count && ws.used[v->id] == 0u && !v->is_unused_attr &&
                v->name.ptr != NULL && strncmp(v->name.ptr, "__arg", 5u) != 0) {
                (void)zeus_diag_warnf(p->diags, ZEUS_WARN_UNUSED_PARAM, "unused-parameter", v->loc,
                                     "unused parameter '%s'", v->name.ptr);
            }
        }
    }
    if ((ws.flags & ZEUS_WARN_RETURN_TYPE) != 0u &&
        fn->type != NULL && fn->type->ret != NULL && fn->type->ret->kind != TY_VOID &&
        !fn->is_noreturn &&
        (fn->name.ptr == NULL || strcmp(fn->name.ptr, "main") != 0)) {
        if (!stmt_always_returns(fn->body)) {
            (void)zeus_diag_warnf(p->diags, ZEUS_WARN_RETURN_TYPE, "return-type", fn->loc,
                                 "control reaches end of non-void function '%s'",
                                 fn->name.ptr != NULL ? fn->name.ptr : "");
        }
    }

    free(ws.used);
    free(ws.init);
    free(ws.init_undo);
    free(ws.init_undo_val);
}

/* =========================================================================
 * -Wduplicated-branches & -Wunused-result (warn_unused_result / _Must_use)
 * ========================================================================= */

static void check_discarded_result_rec(Parser *p, const ZeusExpr *e, uint32_t depth) {
    if (e == NULL || depth > 32u) { return; }
    while (e != NULL) {
        if (e->kind == EXPR_CAST && e->cast.is_implicit) {
            e = e->cast.operand;
        } else if (e->kind == EXPR_COMMA) {
            /* lhs of comma was already checked when EXPR_COMMA was constructed */
            e = e->comma.rhs;
        } else {
            break;
        }
    }
    if (e == NULL) { return; }
    if (e->kind == EXPR_CAST && !e->cast.is_implicit &&
        e->type != NULL && e->type->kind == TY_VOID) {
        /* Explicitly silenced via `(void)fn(...)` */
        return;
    }
    if (e->kind == EXPR_TERNARY) {
        check_discarded_result_rec(p, e->ternary.then_expr, depth + 1u);
        check_discarded_result_rec(p, e->ternary.else_expr, depth + 1u);
        return;
    }
    if (e->kind != EXPR_CALL || e->type == NULL || e->type->kind == TY_VOID) {
        return;
    }
    const ZeusExpr *ce = e->call.callee;
    while (ce != NULL && ce->kind == EXPR_CAST && ce->cast.is_implicit) {
        ce = ce->cast.operand;
    }
    const ZeusFunc *cf = (ce != NULL && ce->kind == EXPR_FUNC_REF) ? ce->func_ref : NULL;
    if (cf != NULL && cf->is_warn_unused) {
        (void)zeus_diag_warnf_default(
            p->diags, ZEUS_WARN_UNUSED_RESULT, "unused-result", e->loc,
            "ignoring return value of function '%s' declared with 'warn_unused_result' attribute",
            cf->name.ptr != NULL ? cf->name.ptr : "<fn>");
    }
}

void parser_check_discarded_result(Parser *p, const ZeusExpr *e) {
    if (p == NULL || e == NULL || p->safec_mode || p->diags == NULL) {
        return;
    }
    if ((p->diags->warn_flags & ZEUS_WARN_SUPPRESS_ALL) != 0u ||
        (p->diags->warn_disabled_flags & ZEUS_WARN_UNUSED_RESULT) != 0u) {
        return;
    }
    check_discarded_result_rec(p, e, 0u);
}

typedef struct DupMacroRef {
    const char *name;
    const char *def_file;
    uint32_t def_line;
} DupMacroRef;

static bool dup_collect_macros(const Parser *p, uint32_t start, uint32_t end,
                               DupMacroRef *refs, uint32_t max_refs, uint32_t *out_cnt) {
    *out_cnt = 0u;
    if (p->tok_list == NULL || p->tok_list->trace_range_count == 0u || start >= end) {
        return true;
    }
    uint32_t last_root = UINT32_MAX;
    for (uint32_t i = start; i < end && i < (uint32_t)p->count; i++) {
        uint32_t tid = zeus_token_list_find_trace(p->tok_list, i);
        if (tid == UINT32_MAX) {
            last_root = UINT32_MAX;
            continue;
        }
        uint32_t root = tid;
        uint32_t guard = 0u;
        while (root < p->tok_list->macro_trace_count &&
               p->tok_list->macro_traces[root].parent != UINT32_MAX &&
               guard < 64u) {
            root = p->tok_list->macro_traces[root].parent;
            guard++;
        }
        if (root >= p->tok_list->macro_trace_count) {
            continue;
        }
        if (root == last_root) {
            continue;
        }
        last_root = root;
        if (*out_cnt >= max_refs) {
            return false;
        }
        const ZeusMacroTrace *mt = &p->tok_list->macro_traces[root];
        refs[*out_cnt].name = mt->macro_name;
        refs[*out_cnt].def_file = mt->def_loc.filename;
        refs[*out_cnt].def_line = mt->def_loc.line;
        (*out_cnt)++;
    }
    return true;
}

static bool dup_tok_is_symbolic_const_tok(ZeusTokenKind k) {
    return k == TOK_IDENT ||
           (k >= TOK_KW_CHAR && k <= TOK_KW_VOID &&
            (k == TOK_KW_CHAR || k == TOK_KW_DOUBLE || k == TOK_KW_ENUM ||
             k == TOK_KW_FLOAT || k == TOK_KW_INT || k == TOK_KW_LONG ||
             k == TOK_KW_SHORT || k == TOK_KW_SIGNED || k == TOK_KW_SIZEOF ||
             k == TOK_KW_STRUCT || k == TOK_KW_UNION || k == TOK_KW_UNSIGNED ||
             k == TOK_KW_VOID)) ||
           k == TOK_KW_BOOL || k == TOK_KW_ALIGNOF || k == TOK_KW_TYPEOF;
}

static bool dup_branch_macros_ok(const Parser *p, uint32_t op_tok_idx,
                                 uint32_t a_start, uint32_t a_end,
                                 uint32_t b_start, uint32_t b_end) {
    if (p->tok_list != NULL && p->tok_list->trace_range_count > 0u) {
        /* Never warn when the `if` or `?` operator itself was generated by a macro */
        if (zeus_token_list_find_trace(p->tok_list, op_tok_idx) != UINT32_MAX) {
            return false;
        }
        DupMacroRef a_refs[32];
        DupMacroRef b_refs[32];
        uint32_t a_cnt = 0u;
        uint32_t b_cnt = 0u;
        if (!dup_collect_macros(p, a_start, a_end, a_refs, 32u, &a_cnt) ||
            !dup_collect_macros(p, b_start, b_end, b_refs, 32u, &b_cnt)) {
            return false;
        }
        if (a_cnt != b_cnt) {
            return false;
        }
        for (uint32_t i = 0u; i < a_cnt; i++) {
            if (a_refs[i].name == NULL || b_refs[i].name == NULL) {
                if (a_refs[i].name != b_refs[i].name) { return false; }
            } else if (strcmp(a_refs[i].name, b_refs[i].name) != 0) {
                return false;
            }
            if (a_refs[i].def_line != b_refs[i].def_line) {
                return false;
            }
            if (a_refs[i].def_file != b_refs[i].def_file) {
                if (a_refs[i].def_file == NULL || b_refs[i].def_file == NULL ||
                    strcmp(a_refs[i].def_file, b_refs[i].def_file) != 0) {
                    return false;
                }
            }
        }
    }
    /* Distinguish distinct enum constants, constexpr identifiers, and sizeof(T1) vs sizeof(T2)
     * that fold to identical integer literals in the AST (e.g. ARM64_RELOC_UNSIGNED vs X86_64_RELOC_UNSIGNED). */
    if (p->tokens != NULL && a_start < a_end && b_start < b_end) {
        uint32_t ai = a_start;
        uint32_t bi = b_start;
        uint32_t steps = 0u;
        while (steps < 256u) {
            while (ai < a_end && ai < (uint32_t)p->count &&
                   !dup_tok_is_symbolic_const_tok((ZeusTokenKind)p->tokens[ai].kind)) {
                ai++;
            }
            while (bi < b_end && bi < (uint32_t)p->count &&
                   !dup_tok_is_symbolic_const_tok((ZeusTokenKind)p->tokens[bi].kind)) {
                bi++;
            }
            bool a_done = (ai >= a_end || ai >= (uint32_t)p->count);
            bool b_done = (bi >= b_end || bi >= (uint32_t)p->count);
            if (a_done || b_done) {
                if (a_done != b_done) { return false; }
                break;
            }
            if (p->tokens[ai].kind != p->tokens[bi].kind) {
                return false;
            }
            if (p->tokens[ai].kind == TOK_IDENT &&
                p->tokens[ai].text.ptr != p->tokens[bi].text.ptr) {
                return false;
            }
            ai++;
            bi++;
            steps++;
        }
    }
    return true;
}

static bool dup_expr_is_void_noop(const ZeusExpr *e) {
    if (e == NULL) { return true; }
    if (e->kind == EXPR_CAST && !e->cast.is_implicit &&
        e->type != NULL && e->type->kind == TY_VOID) {
        const ZeusExpr *op = e->cast.operand;
        while (op != NULL && op->kind == EXPR_CAST && op->cast.is_implicit) {
            op = op->cast.operand;
        }
        if (op == NULL || op->kind == EXPR_INT_LIT || op->kind == EXPR_FLOAT_LIT ||
            op->kind == EXPR_STR_LIT || op->kind == EXPR_VAR || op->kind == EXPR_GLOBAL) {
            return true;
        }
    }
    return false;
}

static bool dup_stmt_is_noop(const ZeusStmt *s, uint32_t depth) {
    if (depth > 32u) { return false; }
    if (s == NULL || s->kind == STMT_EMPTY) { return true; }
    if (s->kind == STMT_BLOCK) {
        for (const ZeusStmt *c = s->block.first; c != NULL; c = c->next) {
            if (!dup_stmt_is_noop(c, depth + 1u)) {
                return false;
            }
        }
        return true;
    }
    if (s->kind == STMT_DO_WHILE && s->loop.cond != NULL &&
        s->loop.cond->kind == EXPR_INT_LIT && s->loop.cond->int_val == 0u) {
        return dup_stmt_is_noop(s->loop.body, depth + 1u);
    }
    if (s->kind == STMT_EXPR) {
        return dup_expr_is_void_noop(s->expr);
    }
    return false;
}

typedef struct DupCmpCtx {
    uint32_t budget;
    const ZeusVar *var_a[16];
    const ZeusVar *var_b[16];
    uint32_t var_pair_count;
} DupCmpCtx;

static bool dup_expr_eq(DupCmpCtx *ctx, const ZeusExpr *a, const ZeusExpr *b, uint32_t depth);
static bool dup_stmt_eq(DupCmpCtx *ctx, const ZeusStmt *a, const ZeusStmt *b, uint32_t depth);
static bool dup_stmt_list_eq(DupCmpCtx *ctx, const ZeusStmt *a, const ZeusStmt *b, uint32_t depth);

static bool dup_init_eq(DupCmpCtx *ctx, const ZeusInit *a, const ZeusInit *b, uint32_t depth) {
    if (a == NULL || b == NULL) { return a == b; }
    if (depth > 48u || ctx->budget == 0u) { return false; }
    ctx->budget--;
    if (a->kind != b->kind) { return false; }
    if ((a->type == NULL) != (b->type == NULL)) { return false; }
    if (a->type != NULL && !zeus_types_compatible(a->type, b->type)) { return false; }
    switch (a->kind) {
        case INIT_EXPR:
            return dup_expr_eq(ctx, a->expr, b->expr, depth + 1u);
        case INIT_STR:
            return a->str_val.len == b->str_val.len &&
                   (a->str_val.len == 0u ||
                    memcmp(a->str_val.ptr, b->str_val.ptr, a->str_val.len) == 0);
        case INIT_LIST: {
            if (a->item_count != b->item_count) { return false; }
            const ZeusInitItem *ia = a->items;
            const ZeusInitItem *ib = b->items;
            while (ia != NULL && ib != NULL) {
                if (ia->offset != ib->offset || ia->field != ib->field || ia->index != ib->index) {
                    return false;
                }
                if (!dup_init_eq(ctx, ia->value, ib->value, depth + 1u)) {
                    return false;
                }
                ia = ia->next;
                ib = ib->next;
            }
            return ia == NULL && ib == NULL;
        }
        default:
            return false;
    }
}

static bool dup_expr_eq(DupCmpCtx *ctx, const ZeusExpr *a, const ZeusExpr *b, uint32_t depth) {
    if (a == NULL || b == NULL) { return a == b; }
    if (depth > 48u || ctx->budget == 0u) { return false; }
    ctx->budget--;
    if (a->kind != b->kind) { return false; }
    switch (a->kind) {
        case EXPR_INT_LIT:
            if (a->int_val != b->int_val) { return false; }
            if ((a->type == NULL) != (b->type == NULL)) { return false; }
            if (a->type != NULL &&
                (a->type->kind != b->type->kind || a->type->is_unsigned != b->type->is_unsigned)) {
                return false;
            }
            return true;
        case EXPR_FLOAT_LIT:
            if ((a->type == NULL) != (b->type == NULL)) { return false; }
            if (a->type != NULL && a->type->kind != b->type->kind) { return false; }
            return memcmp(&a->float_val, &b->float_val, sizeof(double)) == 0;
        case EXPR_STR_LIT:
            return a->str_val.len == b->str_val.len &&
                   (a->str_val.len == 0u ||
                    memcmp(a->str_val.ptr, b->str_val.ptr, a->str_val.len) == 0);
        case EXPR_VAR:
            if (a->var == b->var) { return true; }
            for (uint32_t i = 0u; i < ctx->var_pair_count; i++) {
                if (ctx->var_a[i] == a->var && ctx->var_b[i] == b->var) {
                    return true;
                }
            }
            return false;
        case EXPR_GLOBAL:
            return a->global == b->global;
        case EXPR_FUNC_REF:
            return a->func_ref == b->func_ref;
        case EXPR_UNARY:
            return a->unary.op == b->unary.op &&
                   a->unary.is_decay == b->unary.is_decay &&
                   dup_expr_eq(ctx, a->unary.operand, b->unary.operand, depth + 1u);
        case EXPR_POST_INC:
        case EXPR_POST_DEC:
            return dup_expr_eq(ctx, a->unary.operand, b->unary.operand, depth + 1u);
        case EXPR_BINARY:
            return a->binary.op == b->binary.op &&
                   dup_expr_eq(ctx, a->binary.lhs, b->binary.lhs, depth + 1u) &&
                   dup_expr_eq(ctx, a->binary.rhs, b->binary.rhs, depth + 1u);
        case EXPR_ASSIGN:
            return a->assign.is_compound == b->assign.is_compound &&
                   a->assign.op == b->assign.op &&
                   dup_expr_eq(ctx, a->assign.lhs, b->assign.lhs, depth + 1u) &&
                   dup_expr_eq(ctx, a->assign.rhs, b->assign.rhs, depth + 1u);
        case EXPR_TERNARY:
            return dup_expr_eq(ctx, a->ternary.cond, b->ternary.cond, depth + 1u) &&
                   dup_expr_eq(ctx, a->ternary.then_expr, b->ternary.then_expr, depth + 1u) &&
                   dup_expr_eq(ctx, a->ternary.else_expr, b->ternary.else_expr, depth + 1u);
        case EXPR_CAST:
            if (a->cast.is_implicit != b->cast.is_implicit) { return false; }
            if ((a->type == NULL) != (b->type == NULL)) { return false; }
            if (a->type != NULL && !zeus_types_compatible(a->type, b->type)) { return false; }
            return dup_expr_eq(ctx, a->cast.operand, b->cast.operand, depth + 1u);
        case EXPR_CALL:
            if (a->call.arg_count != b->call.arg_count) { return false; }
            if (!dup_expr_eq(ctx, a->call.callee, b->call.callee, depth + 1u)) { return false; }
            for (uint32_t i = 0u; i < a->call.arg_count; i++) {
                if (!dup_expr_eq(ctx, a->call.args[i], b->call.args[i], depth + 1u)) {
                    return false;
                }
            }
            return true;
        case EXPR_COMMA:
            return dup_expr_eq(ctx, a->comma.lhs, b->comma.lhs, depth + 1u) &&
                   dup_expr_eq(ctx, a->comma.rhs, b->comma.rhs, depth + 1u);
        case EXPR_MEMBER:
            return a->member.is_arrow == b->member.is_arrow &&
                   a->member.field == b->member.field &&
                   a->member.total_offset == b->member.total_offset &&
                   dup_expr_eq(ctx, a->member.base, b->member.base, depth + 1u);
        case EXPR_COMPOUND_LIT:
            if ((a->type == NULL) != (b->type == NULL)) { return false; }
            if (a->type != NULL && !zeus_types_compatible(a->type, b->type)) { return false; }
            return dup_init_eq(ctx, a->compound_lit.init, b->compound_lit.init, depth + 1u);
        case EXPR_VA_ARG:
            if ((a->type == NULL) != (b->type == NULL)) { return false; }
            if (a->type != NULL && !zeus_types_compatible(a->type, b->type)) { return false; }
            return dup_expr_eq(ctx, a->va_arg_expr.ap, b->va_arg_expr.ap, depth + 1u);
        case EXPR_LABEL_ADDR:
            return a->label_addr.name.ptr == b->label_addr.name.ptr;
        case EXPR_SAFEC_TAKE:
            return dup_expr_eq(ctx, a->safec_take.lval, b->safec_take.lval, depth + 1u);
        case EXPR_SAFEC_INTRINSIC:
            return a->safec_intr.intr_kind == b->safec_intr.intr_kind &&
                   dup_expr_eq(ctx, a->safec_intr.arg0, b->safec_intr.arg0, depth + 1u) &&
                   dup_expr_eq(ctx, a->safec_intr.arg1, b->safec_intr.arg1, depth + 1u) &&
                   dup_expr_eq(ctx, a->safec_intr.arg2, b->safec_intr.arg2, depth + 1u);
        case EXPR_STMT_EXPR:
            return dup_stmt_eq(ctx, a->stmt_expr.block, b->stmt_expr.block, depth + 1u) &&
                   dup_expr_eq(ctx, a->stmt_expr.result, b->stmt_expr.result, depth + 1u);
        default:
            return false;
    }
}

static const ZeusStmt *dup_unwrap_single_block(const ZeusStmt *s) {
    uint32_t guard = 0u;
    while (s != NULL && s->kind == STMT_BLOCK && guard < 16u) {
        const ZeusStmt *first = s->block.first;
        while (first != NULL && first->kind == STMT_EMPTY) { first = first->next; }
        if (first == NULL) { break; }
        const ZeusStmt *rest = first->next;
        while (rest != NULL && rest->kind == STMT_EMPTY) { rest = rest->next; }
        if (rest != NULL || first->kind == STMT_VAR_DECL) {
            break;
        }
        s = first;
        guard++;
    }
    return s;
}

static bool dup_stmt_list_eq(DupCmpCtx *ctx, const ZeusStmt *a, const ZeusStmt *b, uint32_t depth) {
    while (a != NULL || b != NULL) {
        while (a != NULL && a->kind == STMT_EMPTY) { a = a->next; }
        while (b != NULL && b->kind == STMT_EMPTY) { b = b->next; }
        if (a == NULL || b == NULL) { return a == b; }
        if (!dup_stmt_eq(ctx, a, b, depth + 1u)) { return false; }
        a = a->next;
        b = b->next;
    }
    return true;
}

static bool dup_stmt_eq(DupCmpCtx *ctx, const ZeusStmt *a, const ZeusStmt *b, uint32_t depth) {
    if (depth > 48u || ctx->budget == 0u) { return false; }
    ctx->budget--;
    a = dup_unwrap_single_block(a);
    b = dup_unwrap_single_block(b);
    if (a == NULL || b == NULL) { return a == b; }
    if (a->kind != b->kind) { return false; }
    switch (a->kind) {
        case STMT_EMPTY:
        case STMT_BREAK:
        case STMT_CONTINUE:
            return true;
        case STMT_EXPR:
            return dup_expr_eq(ctx, a->expr, b->expr, depth + 1u);
        case STMT_BLOCK:
            return dup_stmt_list_eq(ctx, a->block.first, b->block.first, depth + 1u);
        case STMT_VAR_DECL: {
            if (a->var_decl.var == NULL || b->var_decl.var == NULL) { return false; }
            if (a->var_decl.var->static_global != NULL || b->var_decl.var->static_global != NULL) {
                return false;
            }
            if (a->var_decl.var->name.ptr != b->var_decl.var->name.ptr) { return false; }
            if ((a->var_decl.var->type == NULL) != (b->var_decl.var->type == NULL)) { return false; }
            if (a->var_decl.var->type != NULL &&
                !zeus_types_compatible(a->var_decl.var->type, b->var_decl.var->type)) {
                return false;
            }
            if (!dup_init_eq(ctx, a->var_decl.init, b->var_decl.init, depth + 1u)) {
                return false;
            }
            if (ctx->var_pair_count >= 16u) { return false; }
            ctx->var_a[ctx->var_pair_count] = a->var_decl.var;
            ctx->var_b[ctx->var_pair_count] = b->var_decl.var;
            ctx->var_pair_count++;
            return true;
        }
        case STMT_IF:
            return dup_expr_eq(ctx, a->if_stmt.cond, b->if_stmt.cond, depth + 1u) &&
                   dup_stmt_eq(ctx, a->if_stmt.then_stmt, b->if_stmt.then_stmt, depth + 1u) &&
                   dup_stmt_eq(ctx, a->if_stmt.else_stmt, b->if_stmt.else_stmt, depth + 1u);
        case STMT_WHILE:
        case STMT_DO_WHILE:
            return dup_expr_eq(ctx, a->loop.cond, b->loop.cond, depth + 1u) &&
                   dup_stmt_eq(ctx, a->loop.body, b->loop.body, depth + 1u);
        case STMT_FOR:
            return dup_stmt_list_eq(ctx, a->for_stmt.init, b->for_stmt.init, depth + 1u) &&
                   dup_expr_eq(ctx, a->for_stmt.cond, b->for_stmt.cond, depth + 1u) &&
                   dup_expr_eq(ctx, a->for_stmt.post, b->for_stmt.post, depth + 1u) &&
                   dup_stmt_eq(ctx, a->for_stmt.body, b->for_stmt.body, depth + 1u);
        case STMT_SWITCH:
            return dup_expr_eq(ctx, a->switch_stmt.cond, b->switch_stmt.cond, depth + 1u) &&
                   dup_stmt_eq(ctx, a->switch_stmt.body, b->switch_stmt.body, depth + 1u);
        case STMT_CASE:
            return a->case_stmt.value == b->case_stmt.value &&
                   dup_stmt_eq(ctx, a->case_stmt.body, b->case_stmt.body, depth + 1u);
        case STMT_DEFAULT:
            return dup_stmt_eq(ctx, a->case_stmt.body, b->case_stmt.body, depth + 1u);
        case STMT_GOTO:
            return a->goto_stmt.target.ptr == b->goto_stmt.target.ptr;
        case STMT_GOTO_EXPR:
            return dup_expr_eq(ctx, a->goto_expr.target, b->goto_expr.target, depth + 1u);
        case STMT_RETURN:
            return dup_expr_eq(ctx, a->ret.value, b->ret.value, depth + 1u);
        case STMT_ASM_BARRIER:
            return a->asm_barrier.kind == b->asm_barrier.kind;
        default:
            return false;
    }
}

void parser_check_duplicated_if(Parser *p, uint32_t if_tok_idx,
                                uint32_t then_start, uint32_t then_end,
                                uint32_t else_start, uint32_t else_end,
                                ZeusSourceLoc loc,
                                const ZeusStmt *then_s, const ZeusStmt *else_s) {
    if (p == NULL || p->diags == NULL || then_s == NULL || else_s == NULL) {
        return;
    }
    if ((p->diags->warn_flags & ZEUS_WARN_DUPLICATED_BRANCHES) == 0u ||
        (p->diags->warn_flags & ZEUS_WARN_SUPPRESS_ALL) != 0u) {
        return;
    }
    if (dup_stmt_is_noop(then_s, 0u) && dup_stmt_is_noop(else_s, 0u)) {
        return;
    }
    if (!dup_branch_macros_ok(p, if_tok_idx, then_start, then_end, else_start, else_end)) {
        return;
    }
    DupCmpCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.budget = 512u;
    if (dup_stmt_eq(&ctx, then_s, else_s, 0u)) {
        (void)zeus_diag_warnf(p->diags, ZEUS_WARN_DUPLICATED_BRANCHES, "duplicated-branches",
                             loc, "this condition has identical branches");
    }
}

void parser_check_duplicated_ternary(Parser *p, uint32_t q_tok_idx,
                                     uint32_t then_start, uint32_t then_end,
                                     uint32_t else_start, uint32_t else_end,
                                     ZeusSourceLoc loc,
                                     const ZeusExpr *then_e, const ZeusExpr *else_e) {
    if (p == NULL || p->diags == NULL || then_e == NULL || else_e == NULL) {
        return;
    }
    if ((p->diags->warn_flags & ZEUS_WARN_DUPLICATED_BRANCHES) == 0u ||
        (p->diags->warn_flags & ZEUS_WARN_SUPPRESS_ALL) != 0u) {
        return;
    }
    if (dup_expr_is_void_noop(then_e) && dup_expr_is_void_noop(else_e)) {
        return;
    }
    if (!dup_branch_macros_ok(p, q_tok_idx, then_start, then_end, else_start, else_end)) {
        return;
    }
    DupCmpCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.budget = 512u;
    if (dup_expr_eq(&ctx, then_e, else_e, 0u)) {
        (void)zeus_diag_warnf(p->diags, ZEUS_WARN_DUPLICATED_BRANCHES, "duplicated-branches",
                             loc, "this conditional expression has identical branches");
    }
}

