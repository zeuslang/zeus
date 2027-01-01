#include "safec/sc_internal.h"

#include <stdio.h>
#include <string.h>

typedef struct CfgScope {
    uint32_t id;
    uint32_t depth;
    const ZeusVar **vars;
    uint32_t var_count;
    uint32_t var_cap;
    struct CfgScope *parent;
} CfgScope;

typedef struct CfgLoop {
    uint32_t break_bb;
    uint32_t continue_bb;
    uint32_t break_scope_depth;
    uint32_t continue_scope_depth;
} CfgLoop;

typedef struct CfgScopeSnap {
    CfgScope *scope;
    uint32_t var_count;
} CfgScopeSnap;

typedef struct CfgLabel {
    ZeusStr name;
    uint32_t bb;
    bool defined;
    CfgScope *scope;
    CfgScopeSnap *snaps;
    uint32_t snap_count;
    ZeusSourceLoc loc;
    struct CfgLabel *next;
} CfgLabel;

typedef struct CfgGotoFixup {
    ZeusStr target;
    uint32_t bridge_bb;
    CfgScope *scope;
    CfgScopeSnap *snaps;
    uint32_t snap_count;
    bool in_unsafe;
    uint32_t unsafe_id;
    ZeusSourceLoc loc;
    struct CfgGotoFixup *next;
} CfgGotoFixup;

typedef struct CfgCaseMap {
    const ZeusStmt *case_stmt;
    uint32_t bb;
    struct CfgCaseMap *next;
} CfgCaseMap;

typedef struct CfgBuilder {
    ScContext *sc;
    ZeusArena *arena;
    ScCfg *cfg;
    uint32_t cur_bb;
    bool cur_term;
    bool in_unsafe;
    uint32_t unsafe_id;
    uint32_t next_scope_id;
    CfgScope *cur_scope;
    uint32_t scope_depth;
    CfgLoop loop_stack[256];
    uint32_t loop_depth;
    CfgLabel *labels;
    CfgGotoFixup *gotos;
    CfgCaseMap *cases;
} CfgBuilder;

static uint32_t cfg_new_block(CfgBuilder *b) {
    ScCfg *cfg = b->cfg;
    if (cfg->block_count >= cfg->block_cap) {
        uint32_t ncap = cfg->block_cap != 0u ? cfg->block_cap * 2u : 16u;
        ScBlock *nb = ZEUS_ARENA_NEW_ARRAY(b->arena, ScBlock, ncap);
        if (cfg->block_count > 0u) {
            memcpy(nb, cfg->blocks, sizeof(ScBlock) * cfg->block_count);
        }
        cfg->blocks = nb;
        cfg->block_cap = ncap;
    }
    uint32_t id = cfg->block_count++;
    ScBlock *blk = &cfg->blocks[id];
    memset(blk, 0, sizeof(*blk));
    blk->id = id;
    return id;
}

static void cfg_add_edge(CfgBuilder *b, uint32_t from, uint32_t to, uint8_t kind, int64_t cval) {
    ScBlock *fb = &b->cfg->blocks[from];
    if (fb->succ_count >= fb->succ_cap) {
        uint32_t ncap = fb->succ_cap != 0u ? fb->succ_cap * 2u : 4u;
        ScEdge *ns = ZEUS_ARENA_NEW_ARRAY(b->arena, ScEdge, ncap);
        if (fb->succ_count > 0u) {
            memcpy(ns, fb->succs, sizeof(ScEdge) * fb->succ_count);
        }
        fb->succs = ns;
        fb->succ_cap = ncap;
    }
    fb->succs[fb->succ_count].target = to;
    fb->succs[fb->succ_count].kind = kind;
    fb->succs[fb->succ_count].case_val = cval;
    fb->succ_count++;
}

static ScOp *cfg_emit_op(CfgBuilder *b, ScOpKind kind, ZeusSourceLoc loc) {
    if (b->cur_term) { return NULL; }
    ScBlock *blk = &b->cfg->blocks[b->cur_bb];
    if (blk->op_count >= blk->op_cap) {
        uint32_t ncap = blk->op_cap != 0u ? blk->op_cap * 2u : 8u;
        ScOp *no = ZEUS_ARENA_NEW_ARRAY(b->arena, ScOp, ncap);
        if (blk->op_count > 0u) {
            memcpy(no, blk->ops, sizeof(ScOp) * blk->op_count);
        }
        blk->ops = no;
        blk->op_cap = ncap;
    }
    ScOp *op = &blk->ops[blk->op_count++];
    memset(op, 0, sizeof(*op));
    op->kind = (uint8_t)kind;
    op->in_unsafe = b->in_unsafe;
    op->unsafe_id = b->unsafe_id;
    op->loc = loc;
    return op;
}

static void cfg_jump_to(CfgBuilder *b, uint32_t target) {
    if (!b->cur_term) {
        cfg_add_edge(b, b->cur_bb, target, SC_EDGE_UNCOND, 0);
        b->cur_term = true;
    }
}

static CfgLabel *cfg_get_label(CfgBuilder *b, ZeusStr name) {
    for (CfgLabel *l = b->labels; l != NULL; l = l->next) {
        if (l->name.ptr == name.ptr) { return l; }
    }
    CfgLabel *nl = ZEUS_ARENA_NEW(b->arena, CfgLabel);
    nl->name = name;
    nl->bb = cfg_new_block(b);
    nl->next = b->labels;
    b->labels = nl;
    return nl;
}

static CfgScopeSnap *cfg_snapshot_scopes(CfgBuilder *b, uint32_t *out_count) {
    uint32_t d = b->scope_depth;
    if (d == 0u) {
        *out_count = 0u;
        return NULL;
    }
    CfgScopeSnap *arr = ZEUS_ARENA_NEW_ARRAY(b->arena, CfgScopeSnap, d);
    uint32_t idx = d;
    for (CfgScope *s = b->cur_scope; s != NULL && idx > 0u; s = s->parent) {
        idx--;
        arr[idx].scope = s;
        arr[idx].var_count = s->var_count;
    }
    *out_count = d;
    return arr;
}

static uint32_t cfg_get_case_bb(CfgBuilder *b, const ZeusStmt *cs) {
    for (CfgCaseMap *c = b->cases; c != NULL; c = c->next) {
        if (c->case_stmt == cs) { return c->bb; }
    }
    CfgCaseMap *nc = ZEUS_ARENA_NEW(b->arena, CfgCaseMap);
    nc->case_stmt = cs;
    nc->bb = cfg_new_block(b);
    nc->next = b->cases;
    b->cases = nc;
    return nc->bb;
}

static void cfg_push_scope(CfgBuilder *b, ZeusSourceLoc loc) {
    CfgScope *s = ZEUS_ARENA_NEW(b->arena, CfgScope);
    s->id = b->next_scope_id++;
    s->parent = b->cur_scope;
    b->cur_scope = s;
    b->scope_depth++;
    s->depth = b->scope_depth;
    ScOp *op = cfg_emit_op(b, SC_OP_SCOPE_BEGIN, loc);
    if (op != NULL) { op->scope_id = s->id; }
}

static void cfg_scope_add_var(CfgBuilder *b, const ZeusVar *var) {
    if (b->cur_scope == NULL || var == NULL || var->static_global != NULL) { return; }
    CfgScope *s = b->cur_scope;
    if (s->var_count >= s->var_cap) {
        uint32_t ncap = s->var_cap != 0u ? s->var_cap * 2u : 8u;
        const ZeusVar **nv = ZEUS_ARENA_NEW_ARRAY(b->arena, const ZeusVar *, ncap);
        if (s->var_count > 0u) {
            memcpy(nv, s->vars, sizeof(const ZeusVar *) * s->var_count);
        }
        s->vars = nv;
        s->var_cap = ncap;
    }
    s->vars[s->var_count++] = var;
}

static void cfg_emit_scope_end(CfgBuilder *b, const CfgScope *s, ZeusSourceLoc loc) {
    if (s == NULL || b->cur_term) { return; }
    ScOp *op = cfg_emit_op(b, SC_OP_SCOPE_END, loc);
    if (op != NULL) {
        op->scope_id = s->id;
        op->scope_vars = s->vars;
        op->scope_var_count = s->var_count;
    }
}

static void cfg_pop_scope(CfgBuilder *b, ZeusSourceLoc loc) {
    if (b->cur_scope == NULL) { return; }
    CfgScope *s = b->cur_scope;
    cfg_emit_scope_end(b, s, loc);
    b->cur_scope = s->parent;
    if (b->scope_depth > 0u) { b->scope_depth--; }
}

static void cfg_emit_unwind_to_depth(CfgBuilder *b, uint32_t target_depth, ZeusSourceLoc loc) {
    uint32_t d = b->scope_depth;
    for (const CfgScope *s = b->cur_scope; s != NULL && d > target_depth; s = s->parent, d--) {
        cfg_emit_scope_end(b, s, loc);
    }
}

static bool sc_name_is_noreturn(const char *n) {
    if (n == NULL) { return false; }
    return strcmp(n, "__assert_rtn") == 0 ||
           strcmp(n, "__assert_fail") == 0 ||
           strcmp(n, "__wasi_assert_fail") == 0 ||
           strcmp(n, "__assert_perror_fail") == 0 ||
           strcmp(n, "_wassert") == 0 ||
           strcmp(n, "_assert") == 0 ||
           strcmp(n, "__assert") == 0 ||
           strcmp(n, "__assert2") == 0 ||
           strcmp(n, "abort") == 0 ||
           strcmp(n, "exit") == 0 ||
           strcmp(n, "_exit") == 0 ||
           strcmp(n, "_Exit") == 0 ||
           strcmp(n, "quick_exit") == 0 ||
           strcmp(n, "thrd_exit") == 0 ||
           strcmp(n, "longjmp") == 0 ||
           strcmp(n, "_longjmp") == 0 ||
           strcmp(n, "siglongjmp") == 0 ||
           strcmp(n, "__longjmp_chk") == 0 ||
           strcmp(n, "__builtin_unreachable") == 0 ||
           strcmp(n, "__builtin_trap") == 0 ||
           strcmp(n, "__safec_panic") == 0 ||
           strcmp(n, "__safec_panic_at") == 0;
}

bool sc_expr_is_noreturn(const ZeusExpr *e) {
    uint32_t depth = 0u;
    while (e != NULL && depth < 32u) {
        depth++;
        if (e->kind == EXPR_CAST) {
            e = e->cast.operand;
            continue;
        }
        if (e->kind == EXPR_CALL) {
            const ZeusExpr *cal = e->call.callee;
            while (cal != NULL && cal->kind == EXPR_CAST) { cal = cal->cast.operand; }
            if (cal != NULL && cal->kind == EXPR_FUNC_REF && cal->func_ref != NULL) {
                if (cal->func_ref->is_noreturn) { return true; }
                if (sc_name_is_noreturn(cal->func_ref->name.ptr)) { return true; }
            }
            return false;
        }
        if (e->kind == EXPR_COMMA) {
            return sc_expr_is_noreturn(e->comma.lhs) || sc_expr_is_noreturn(e->comma.rhs);
        }
        if (e->kind == EXPR_TERNARY) {
            return sc_expr_is_noreturn(e->ternary.then_expr) &&
                   sc_expr_is_noreturn(e->ternary.else_expr);
        }
        return false;
    }
    return false;
}

const ZeusExpr *sc_unwrap_truthy_cast(const ZeusExpr *e) {
    while (e != NULL && e->kind == EXPR_CAST && e->cast.operand != NULL) {
        const ZeusExpr *op = e->cast.operand;
        if (e->expect_hint != 0u) {
            e = op;
            continue;
        }
        if (e->type != NULL && e->type->kind == TY_BOOL) {
            e = op;
            continue;
        }
        if (e->cast.is_implicit && e->type != NULL && op->type != NULL) {
            if (e->type->kind == TY_PTR && op->type->kind == TY_PTR) {
                e = op;
                continue;
            }
            if (zeus_type_is_integer(e->type) && zeus_type_is_integer(op->type) &&
                e->type->size >= op->type->size) {
                e = op;
                continue;
            }
        }
        break;
    }
    return e;
}

/* Edge-split boolean conditions for short-circuit && and || so edge-sensitive passes
 * (nullability, tagged unions, DBM bounds) see narrowed facts on the RHS of `p && p->x`. */
static void cfg_build_cond(CfgBuilder *b, const ZeusExpr *cond, uint32_t true_bb, uint32_t false_bb) {
    if (b->cur_term) { return; }
    cond = sc_unwrap_truthy_cast(cond);
    if (cond == NULL) {
        cfg_jump_to(b, true_bb);
        return;
    }
    if (cond->kind == EXPR_INT_LIT) {
        cfg_jump_to(b, cond->int_val != 0u ? true_bb : false_bb);
        return;
    }
    if (cond->kind == EXPR_BINARY && cond->binary.op == BIN_LOGAND) {
        uint32_t rhs_bb = cfg_new_block(b);
        cfg_build_cond(b, cond->binary.lhs, rhs_bb, false_bb);
        b->cur_bb = rhs_bb;
        b->cur_term = false;
        cfg_build_cond(b, cond->binary.rhs, true_bb, false_bb);
        return;
    }
    if (cond->kind == EXPR_BINARY && cond->binary.op == BIN_LOGOR) {
        uint32_t rhs_bb = cfg_new_block(b);
        cfg_build_cond(b, cond->binary.lhs, true_bb, rhs_bb);
        b->cur_bb = rhs_bb;
        b->cur_term = false;
        cfg_build_cond(b, cond->binary.rhs, true_bb, false_bb);
        return;
    }
    if (cond->kind == EXPR_UNARY && cond->unary.op == UN_LOGNOT &&
        cond->unary.operand != NULL) {
        cfg_build_cond(b, cond->unary.operand, false_bb, true_bb);
        return;
    }
    ScOp *op = cfg_emit_op(b, SC_OP_BRANCH, cond->loc);
    if (op != NULL) { op->expr = cond; }
    cfg_add_edge(b, b->cur_bb, true_bb, SC_EDGE_TRUE, 0);
    cfg_add_edge(b, b->cur_bb, false_bb, SC_EDGE_FALSE, 0);
    b->cur_term = true;
}

static void cfg_build_stmt(CfgBuilder *b, const ZeusStmt *st) {
    if (st == NULL) { return; }

    bool saved_unsafe = b->in_unsafe;
    uint32_t saved_uid = b->unsafe_id;
    if ((st->safec_flags & SC_STMT_UNSAFE) != 0u) {
        b->in_unsafe = true;
        b->unsafe_id = st->unsafe_region_id;
    }

    switch (st->kind) {
        case STMT_EMPTY:
        case STMT_ASM_BARRIER:
        case STMT_ASM_CPUID:
            break;

        case STMT_EXPR:
            if (st->expr != NULL) {
                const ZeusExpr *se = st->expr;
                while (se->kind == EXPR_CAST && se->type != NULL && se->type->kind == TY_VOID &&
                       se->cast.operand != NULL) {
                    se = se->cast.operand;
                }
                if (se->kind == EXPR_TERNARY &&
                    (sc_expr_is_noreturn(se->ternary.then_expr) ||
                     sc_expr_is_noreturn(se->ternary.else_expr))) {
                    uint32_t then_bb = cfg_new_block(b);
                    uint32_t else_bb = cfg_new_block(b);
                    uint32_t merge_bb = cfg_new_block(b);
                    cfg_build_cond(b, se->ternary.cond, then_bb, else_bb);

                    b->cur_bb = then_bb;
                    b->cur_term = false;
                    if (se->ternary.then_expr != NULL) {
                        ScOp *top = cfg_emit_op(b, SC_OP_EVAL, se->ternary.then_expr->loc);
                        if (top != NULL) { top->expr = se->ternary.then_expr; top->stmt = st; }
                    }
                    if (sc_expr_is_noreturn(se->ternary.then_expr)) {
                        (void)cfg_emit_op(b, SC_OP_UNREACHABLE, se->loc);
                        b->cur_term = true;
                    } else {
                        cfg_jump_to(b, merge_bb);
                    }

                    b->cur_bb = else_bb;
                    b->cur_term = false;
                    if (se->ternary.else_expr != NULL) {
                        ScOp *eop = cfg_emit_op(b, SC_OP_EVAL, se->ternary.else_expr->loc);
                        if (eop != NULL) { eop->expr = se->ternary.else_expr; eop->stmt = st; }
                    }
                    if (sc_expr_is_noreturn(se->ternary.else_expr)) {
                        (void)cfg_emit_op(b, SC_OP_UNREACHABLE, se->loc);
                        b->cur_term = true;
                    } else {
                        cfg_jump_to(b, merge_bb);
                    }

                    b->cur_bb = merge_bb;
                    b->cur_term = false;
                } else if (se->kind == EXPR_BINARY &&
                           (se->binary.op == BIN_LOGOR || se->binary.op == BIN_LOGAND) &&
                           sc_expr_is_noreturn(se->binary.rhs)) {
                    uint32_t rhs_bb = cfg_new_block(b);
                    uint32_t merge_bb = cfg_new_block(b);
                    if (se->binary.op == BIN_LOGOR) {
                        cfg_build_cond(b, se->binary.lhs, merge_bb, rhs_bb);
                    } else {
                        cfg_build_cond(b, se->binary.lhs, rhs_bb, merge_bb);
                    }
                    b->cur_bb = rhs_bb;
                    b->cur_term = false;
                    ScOp *rop = cfg_emit_op(b, SC_OP_EVAL, se->binary.rhs->loc);
                    if (rop != NULL) { rop->expr = se->binary.rhs; rop->stmt = st; }
                    (void)cfg_emit_op(b, SC_OP_UNREACHABLE, se->loc);
                    b->cur_term = true;

                    b->cur_bb = merge_bb;
                    b->cur_term = false;
                } else {
                    ScOp *op = cfg_emit_op(b, SC_OP_EVAL, st->loc);
                    if (op != NULL) { op->expr = st->expr; op->stmt = st; }
                    if (sc_expr_is_noreturn(se)) {
                        (void)cfg_emit_op(b, SC_OP_UNREACHABLE, st->loc);
                        b->cur_term = true;
                        b->cur_bb = cfg_new_block(b);
                        b->cur_term = true;
                    }
                }
            }
            break;

        case STMT_VAR_DECL: {
            ScOp *op = cfg_emit_op(b, SC_OP_DECL, st->loc);
            if (op != NULL) {
                op->var = st->var_decl.var;
                op->init = st->var_decl.init;
                op->stmt = st;
            }
            cfg_scope_add_var(b, st->var_decl.var);
            break;
        }

        case STMT_BLOCK:
            cfg_push_scope(b, st->loc);
            for (const ZeusStmt *c = st->block.first; c != NULL; c = c->next) {
                cfg_build_stmt(b, c);
            }
            cfg_pop_scope(b, st->loc);
            break;

        case STMT_IF: {
            uint32_t then_bb = cfg_new_block(b);
            uint32_t merge_bb = cfg_new_block(b);
            uint32_t else_bb = st->if_stmt.else_stmt != NULL ? cfg_new_block(b) : merge_bb;
            cfg_build_cond(b, st->if_stmt.cond, then_bb, else_bb);

            b->cur_bb = then_bb;
            b->cur_term = false;
            cfg_build_stmt(b, st->if_stmt.then_stmt);
            cfg_jump_to(b, merge_bb);

            if (st->if_stmt.else_stmt != NULL) {
                b->cur_bb = else_bb;
                b->cur_term = false;
                cfg_build_stmt(b, st->if_stmt.else_stmt);
                cfg_jump_to(b, merge_bb);
            }
            b->cur_bb = merge_bb;
            b->cur_term = false;
            break;
        }

        case STMT_WHILE: {
            uint32_t cond_bb = cfg_new_block(b);
            uint32_t body_bb = cfg_new_block(b);
            uint32_t exit_bb = cfg_new_block(b);
            cfg_jump_to(b, cond_bb);

            b->cur_bb = cond_bb;
            b->cur_term = false;
            cfg_build_cond(b, st->loop.cond, body_bb, exit_bb);

            if (b->loop_depth < 256u) {
                b->loop_stack[b->loop_depth].break_bb = exit_bb;
                b->loop_stack[b->loop_depth].continue_bb = cond_bb;
                b->loop_stack[b->loop_depth].break_scope_depth = b->scope_depth;
                b->loop_stack[b->loop_depth].continue_scope_depth = b->scope_depth;
                b->loop_depth++;
            }
            b->cur_bb = body_bb;
            b->cur_term = false;
            cfg_build_stmt(b, st->loop.body);
            cfg_jump_to(b, cond_bb);
            if (b->loop_depth > 0u) { b->loop_depth--; }

            b->cur_bb = exit_bb;
            b->cur_term = false;
            break;
        }

        case STMT_DO_WHILE: {
            uint32_t body_bb = cfg_new_block(b);
            uint32_t cond_bb = cfg_new_block(b);
            uint32_t exit_bb = cfg_new_block(b);
            cfg_jump_to(b, body_bb);

            if (b->loop_depth < 256u) {
                b->loop_stack[b->loop_depth].break_bb = exit_bb;
                b->loop_stack[b->loop_depth].continue_bb = cond_bb;
                b->loop_stack[b->loop_depth].break_scope_depth = b->scope_depth;
                b->loop_stack[b->loop_depth].continue_scope_depth = b->scope_depth;
                b->loop_depth++;
            }
            b->cur_bb = body_bb;
            b->cur_term = false;
            cfg_build_stmt(b, st->loop.body);
            cfg_jump_to(b, cond_bb);
            if (b->loop_depth > 0u) { b->loop_depth--; }

            b->cur_bb = cond_bb;
            b->cur_term = false;
            cfg_build_cond(b, st->loop.cond, body_bb, exit_bb);

            b->cur_bb = exit_bb;
            b->cur_term = false;
            break;
        }

        case STMT_FOR: {
            cfg_push_scope(b, st->loc);
            if (st->for_stmt.init != NULL) {
                for (const ZeusStmt *is = st->for_stmt.init; is != NULL; is = is->next) {
                    cfg_build_stmt(b, is);
                }
            }
            uint32_t cond_bb = cfg_new_block(b);
            uint32_t body_bb = cfg_new_block(b);
            uint32_t post_bb = cfg_new_block(b);
            uint32_t exit_bb = cfg_new_block(b);
            cfg_jump_to(b, cond_bb);

            b->cur_bb = cond_bb;
            b->cur_term = false;
            b->cfg->blocks[cond_bb].for_loop_stmt = st;
            if (st->for_stmt.cond != NULL) {
                cfg_build_cond(b, st->for_stmt.cond, body_bb, exit_bb);
            } else {
                cfg_jump_to(b, body_bb);
            }

            if (b->loop_depth < 256u) {
                b->loop_stack[b->loop_depth].break_bb = exit_bb;
                b->loop_stack[b->loop_depth].continue_bb = post_bb;
                b->loop_stack[b->loop_depth].break_scope_depth = b->scope_depth;
                b->loop_stack[b->loop_depth].continue_scope_depth = b->scope_depth;
                b->loop_depth++;
            }
            b->cur_bb = body_bb;
            b->cur_term = false;
            cfg_build_stmt(b, st->for_stmt.body);
            cfg_jump_to(b, post_bb);
            if (b->loop_depth > 0u) { b->loop_depth--; }

            b->cur_bb = post_bb;
            b->cur_term = false;
            if (st->for_stmt.post != NULL) {
                ScOp *op = cfg_emit_op(b, SC_OP_EVAL, st->for_stmt.post->loc);
                if (op != NULL) { op->expr = st->for_stmt.post; }
            }
            cfg_jump_to(b, cond_bb);

            b->cur_bb = exit_bb;
            b->cur_term = false;
            cfg_pop_scope(b, st->loc);
            break;
        }

        case STMT_SWITCH: {
            uint32_t exit_bb = cfg_new_block(b);
            uint32_t def_bb = exit_bb;
            ScOp *sw_op = cfg_emit_op(b, SC_OP_SWITCH, st->loc);
            if (sw_op != NULL) {
                sw_op->expr = st->switch_stmt.cond;
                sw_op->stmt = st;
            }
            uint32_t sw_bb = b->cur_bb;
            if (!b->cur_term) {
                for (const ZeusSwitchCase *sc = st->switch_stmt.cases; sc != NULL; sc = sc->next) {
                    uint32_t cbb = cfg_get_case_bb(b, sc->case_stmt);
                    if (sc->is_default) {
                        def_bb = cbb;
                    } else {
                        cfg_add_edge(b, sw_bb, cbb, SC_EDGE_CASE, sc->value);
                    }
                }
                cfg_add_edge(b, sw_bb, def_bb, SC_EDGE_DEFAULT, 0);
                b->cur_term = true;
            }

            if (b->loop_depth < 256u) {
                b->loop_stack[b->loop_depth].break_bb = exit_bb;
                b->loop_stack[b->loop_depth].break_scope_depth = b->scope_depth;
                if (b->loop_depth > 0u) {
                    b->loop_stack[b->loop_depth].continue_bb =
                        b->loop_stack[b->loop_depth - 1u].continue_bb;
                    b->loop_stack[b->loop_depth].continue_scope_depth =
                        b->loop_stack[b->loop_depth - 1u].continue_scope_depth;
                } else {
                    b->loop_stack[b->loop_depth].continue_bb = exit_bb;
                    b->loop_stack[b->loop_depth].continue_scope_depth = b->scope_depth;
                }
                b->loop_depth++;
            }
            b->cur_bb = cfg_new_block(b); /* unreachable dead block before first case */
            b->cur_term = true;
            cfg_build_stmt(b, st->switch_stmt.body);
            cfg_jump_to(b, exit_bb);
            if (b->loop_depth > 0u) { b->loop_depth--; }

            b->cur_bb = exit_bb;
            b->cur_term = false;
            break;
        }

        case STMT_CASE:
        case STMT_DEFAULT: {
            uint32_t cbb = cfg_get_case_bb(b, st);
            cfg_jump_to(b, cbb);
            b->cur_bb = cbb;
            b->cur_term = false;
            cfg_build_stmt(b, st->case_stmt.body);
            break;
        }

        case STMT_LABEL: {
            CfgLabel *lbl = cfg_get_label(b, st->label_stmt.name);
            lbl->defined = true;
            lbl->scope = b->cur_scope;
            lbl->snaps = cfg_snapshot_scopes(b, &lbl->snap_count);
            lbl->loc = st->loc;
            cfg_jump_to(b, lbl->bb);
            b->cur_bb = lbl->bb;
            b->cur_term = false;
            cfg_build_stmt(b, st->label_stmt.body);
            break;
        }

        case STMT_GOTO: {
            if (!b->cur_term) {
                uint32_t bridge_bb = cfg_new_block(b);
                cfg_jump_to(b, bridge_bb);
                CfgGotoFixup *gf = ZEUS_ARENA_NEW(b->arena, CfgGotoFixup);
                gf->target = st->goto_stmt.target;
                gf->bridge_bb = bridge_bb;
                gf->scope = b->cur_scope;
                gf->snaps = cfg_snapshot_scopes(b, &gf->snap_count);
                gf->in_unsafe = b->in_unsafe;
                gf->unsafe_id = b->unsafe_id;
                gf->loc = st->loc;
                gf->next = b->gotos;
                b->gotos = gf;
            }
            b->cur_bb = cfg_new_block(b);
            b->cur_term = true;
            break;
        }

        case STMT_GOTO_EXPR: {
            if (st->goto_expr.target != NULL) {
                ScOp *op = cfg_emit_op(b, SC_OP_EVAL, st->loc);
                if (op != NULL) { op->expr = st->goto_expr.target; }
            }
            b->cur_term = true;
            b->cur_bb = cfg_new_block(b);
            b->cur_term = true;
            break;
        }

        case STMT_RETURN: {
            ScOp *op = cfg_emit_op(b, SC_OP_RETURN, st->loc);
            if (op != NULL) { op->expr = st->ret.value; op->stmt = st; }
            cfg_emit_unwind_to_depth(b, 0u, st->loc);
            cfg_jump_to(b, b->cfg->exit_bb);
            b->cur_bb = cfg_new_block(b);
            b->cur_term = true;
            break;
        }

        case STMT_BREAK: {
            if (b->loop_depth > 0u) {
                CfgLoop *lp = &b->loop_stack[b->loop_depth - 1u];
                cfg_emit_unwind_to_depth(b, lp->break_scope_depth, st->loc);
                cfg_jump_to(b, lp->break_bb);
            }
            b->cur_bb = cfg_new_block(b);
            b->cur_term = true;
            break;
        }

        case STMT_CONTINUE: {
            if (b->loop_depth > 0u) {
                CfgLoop *lp = &b->loop_stack[b->loop_depth - 1u];
                cfg_emit_unwind_to_depth(b, lp->continue_scope_depth, st->loc);
                cfg_jump_to(b, lp->continue_bb);
            }
            b->cur_bb = cfg_new_block(b);
            b->cur_term = true;
            break;
        }
    }

    b->in_unsafe = saved_unsafe;
    b->unsafe_id = saved_uid;
}

static void cfg_resolve_gotos(CfgBuilder *b) {
    bool check_owned = (b->sc != NULL && (b->sc->flags & ZEUS_SAFEC_NO_OWNERSHIP) == 0u);
    for (CfgGotoFixup *g = b->gotos; g != NULL; g = g->next) {
        CfgLabel *lbl = NULL;
        for (CfgLabel *l = b->labels; l != NULL; l = l->next) {
            if (l->name.ptr == g->target.ptr) {
                lbl = l;
                break;
            }
        }
        if (lbl == NULL || !lbl->defined) { continue; }

        uint32_t common = 0u;
        uint32_t min_d = g->snap_count < lbl->snap_count ? g->snap_count : lbl->snap_count;
        while (common < min_d && g->snaps[common].scope == lbl->snaps[common].scope) {
            common++;
        }

        b->cur_bb = g->bridge_bb;
        b->cur_term = false;
        b->in_unsafe = g->in_unsafe;
        b->unsafe_id = g->unsafe_id;

        /* 1. Unwind all scopes strictly exited by goto (innermost to outermost). */
        for (uint32_t i = g->snap_count; i > common; i--) {
            const CfgScopeSnap *sn = &g->snaps[i - 1u];
            if (sn->scope == NULL) { continue; }
            ScOp *op = cfg_emit_op(b, SC_OP_SCOPE_END, g->loc);
            if (op != NULL) {
                op->scope_id = sn->scope->id;
                op->scope_vars = sn->scope->vars;
                op->scope_var_count =
                    sn->var_count <= sn->scope->var_count ? sn->var_count : sn->scope->var_count;
            }
        }

        /* 2. Backward jump past declarations in the lowest common ancestor scope. */
        if (common > 0u) {
            const CfgScopeSnap *g_lca = &g->snaps[common - 1u];
            const CfgScopeSnap *l_lca = &lbl->snaps[common - 1u];
            if (g_lca->scope != NULL && g_lca->var_count > l_lca->var_count) {
                uint32_t end_vc = g_lca->var_count <= g_lca->scope->var_count
                                      ? g_lca->var_count
                                      : g_lca->scope->var_count;
                if (end_vc > l_lca->var_count) {
                    ScOp *op = cfg_emit_op(b, SC_OP_SCOPE_END, g->loc);
                    if (op != NULL) {
                        op->scope_id = g_lca->scope->id;
                        op->scope_vars = g_lca->scope->vars + l_lca->var_count;
                        op->scope_var_count = end_vc - l_lca->var_count;
                    }
                }
            }
        }

        /* 3. Reject goto jumping forward or into an inner scope past _Owned declarations. */
        if (check_owned) {
            bool saved_u = b->sc->in_unsafe;
            uint32_t saved_uid = b->sc->active_unsafe_id;
            b->sc->in_unsafe = g->in_unsafe;
            b->sc->active_unsafe_id = g->unsafe_id;

            if (common > 0u) {
                const CfgScopeSnap *g_lca = &g->snaps[common - 1u];
                const CfgScopeSnap *l_lca = &lbl->snaps[common - 1u];
                if (l_lca->scope != NULL && l_lca->var_count > g_lca->var_count) {
                    uint32_t lim = l_lca->var_count <= l_lca->scope->var_count
                                       ? l_lca->var_count
                                       : l_lca->scope->var_count;
                    for (uint32_t vi = g_lca->var_count; vi < lim; vi++) {
                        const ZeusVar *v = l_lca->scope->vars[vi];
                        if (v != NULL && v->static_global == NULL &&
                            sc_type_contains_owned(v->type, 0u)) {
                            (void)sc_errorf(
                                b->sc, 6u, g->loc, false,
                                "declare _Owned variables before the goto or restructure control flow without jumping past them",
                                "goto jumps past _Owned declaration '%s'",
                                v->name.ptr != NULL ? v->name.ptr : "");
                            break;
                        }
                    }
                }
            }
            for (uint32_t i = common; i < lbl->snap_count; i++) {
                const CfgScopeSnap *sn = &lbl->snaps[i];
                if (sn->scope == NULL) { continue; }
                uint32_t lim = sn->var_count <= sn->scope->var_count ? sn->var_count
                                                                     : sn->scope->var_count;
                for (uint32_t vi = 0u; vi < lim; vi++) {
                    const ZeusVar *v = sn->scope->vars[vi];
                    if (v != NULL && v->static_global == NULL &&
                        sc_type_contains_owned(v->type, 0u)) {
                        (void)sc_errorf(
                            b->sc, 6u, g->loc, false,
                            "do not jump with goto into a block past _Owned declarations",
                            "goto jumps into scope past _Owned declaration '%s'",
                            v->name.ptr != NULL ? v->name.ptr : "");
                        break;
                    }
                }
            }

            b->sc->in_unsafe = saved_u;
            b->sc->active_unsafe_id = saved_uid;
        }

        cfg_jump_to(b, lbl->bb);
    }
}

static void cfg_dfs_postorder(ScCfg *cfg, uint32_t bb, uint8_t *vis,
                              uint32_t *post, uint32_t *post_cnt) {
    if (bb >= cfg->block_count || vis[bb]) { return; }
    vis[bb] = 1u;
    ScBlock *blk = &cfg->blocks[bb];
    blk->reachable = true;
    for (uint32_t i = 0u; i < blk->succ_count; i++) {
        cfg_dfs_postorder(cfg, blk->succs[i].target, vis, post, post_cnt);
    }
    post[(*post_cnt)++] = bb;
}

ScCfg *sc_cfg_build(ScContext *sc, const ZeusFunc *fn) {
    if (sc == NULL || fn == NULL || !fn->is_defined || fn->body == NULL) {
        return NULL;
    }

    ScCfg *cfg = ZEUS_ARENA_NEW(sc->arena, ScCfg);
    cfg->func = fn;
    cfg->var_count = fn->local_count;
    if (cfg->var_count > 0u) {
        cfg->vars = ZEUS_ARENA_NEW_ARRAY(sc->arena, const ZeusVar *, cfg->var_count);
        for (uint32_t i = 0u; i < fn->param_count; i++) {
            if (fn->params != NULL && fn->params[i] != NULL && fn->params[i]->id < cfg->var_count) {
                cfg->vars[fn->params[i]->id] = fn->params[i];
            }
        }
        for (const ZeusVar *v = fn->locals_head; v != NULL; v = v->next_local) {
            if (v->id < cfg->var_count) {
                cfg->vars[v->id] = v;
            }
        }
    }

    CfgBuilder b;
    memset(&b, 0, sizeof(b));
    b.sc = sc;
    b.arena = sc->arena;
    b.cfg = cfg;
    b.in_unsafe = (fn->safec != NULL && fn->safec->is_unsafe);
    b.unsafe_id = (fn->safec != NULL) ? fn->safec->unsafe_region_id : UINT32_MAX;

    cfg->entry_bb = cfg_new_block(&b);
    cfg->exit_bb = cfg_new_block(&b);
    b.cur_bb = cfg->entry_bb;
    b.cur_term = false;

    cfg_build_stmt(&b, fn->body);
    if (!b.cur_term) {
        cfg_emit_unwind_to_depth(&b, 0u, fn->loc);
        cfg_jump_to(&b, cfg->exit_bb);
    }
    cfg_resolve_gotos(&b);

    /* Compute reachability & RPO order */
    uint32_t nb = cfg->block_count;
    uint8_t *vis = ZEUS_ARENA_NEW_ARRAY(sc->arena, uint8_t, nb);
    uint32_t *post = ZEUS_ARENA_NEW_ARRAY(sc->arena, uint32_t, nb);
    uint32_t post_cnt = 0u;
    cfg_dfs_postorder(cfg, cfg->entry_bb, vis, post, &post_cnt);

    cfg->rpo_order = ZEUS_ARENA_NEW_ARRAY(sc->arena, uint32_t, post_cnt);
    cfg->rpo_count = post_cnt;
    for (uint32_t i = 0u; i < post_cnt; i++) {
        uint32_t bb = post[post_cnt - 1u - i];
        cfg->rpo_order[i] = bb;
        cfg->blocks[bb].rpo_idx = i;
    }

    /* Populate predecessor lists from reachable blocks & mark loop headers */
    for (uint32_t i = 0u; i < post_cnt; i++) {
        uint32_t u = cfg->rpo_order[i];
        ScBlock *ub = &cfg->blocks[u];
        for (uint32_t e = 0u; e < ub->succ_count; e++) {
            uint32_t v = ub->succs[e].target;
            if (v >= nb || !cfg->blocks[v].reachable) { continue; }
            ScBlock *vb = &cfg->blocks[v];
            if (vb->pred_count >= vb->pred_cap) {
                uint32_t ncap = vb->pred_cap != 0u ? vb->pred_cap * 2u : 4u;
                uint32_t *np = ZEUS_ARENA_NEW_ARRAY(sc->arena, uint32_t, ncap);
                if (vb->pred_count > 0u) {
                    memcpy(np, vb->preds, sizeof(uint32_t) * vb->pred_count);
                }
                vb->preds = np;
                vb->pred_cap = ncap;
            }
            vb->preds[vb->pred_count++] = u;
            if (ub->rpo_idx >= vb->rpo_idx) {
                vb->is_loop_header = true;
            }
        }
    }

    return cfg;
}

static const char *sc_op_name(ScOpKind k) {
    switch (k) {
        case SC_OP_SCOPE_BEGIN: return "SCOPE_BEGIN";
        case SC_OP_SCOPE_END: return "SCOPE_END";
        case SC_OP_DECL: return "DECL";
        case SC_OP_EVAL: return "EVAL";
        case SC_OP_BRANCH: return "BRANCH";
        case SC_OP_SWITCH: return "SWITCH";
        case SC_OP_RETURN: return "RETURN";
        case SC_OP_UNREACHABLE: return "UNREACHABLE";
    }
    return "?";
}

void sc_cfg_dump(const ScCfg *cfg, FILE *out) {
    if (cfg == NULL || out == NULL) { return; }
    fprintf(out, "=== Safe C CFG: %s (blocks=%u, rpo=%u, vars=%u) ===\n",
            cfg->func->name.ptr != NULL ? cfg->func->name.ptr : "<anon>",
            cfg->block_count, cfg->rpo_count, cfg->var_count);
    for (uint32_t ri = 0u; ri < cfg->rpo_count; ri++) {
        const ScBlock *blk = &cfg->blocks[cfg->rpo_order[ri]];
        fprintf(out, "  B%u%s (preds:", blk->id, blk->is_loop_header ? " [loop]" : "");
        for (uint32_t p = 0u; p < blk->pred_count; p++) {
            fprintf(out, "%sB%u", p == 0u ? " " : ",", blk->preds[p]);
        }
        fprintf(out, "):\n");
        for (uint32_t oi = 0u; oi < blk->op_count; oi++) {
            const ScOp *op = &blk->ops[oi];
            fprintf(out, "    %s%s", sc_op_name((ScOpKind)op->kind),
                    op->in_unsafe ? " [unsafe]" : "");
            if (op->kind == SC_OP_DECL && op->var != NULL) {
                fprintf(out, " %s (id=%u)", op->var->name.ptr, op->var->id);
            } else if (op->kind == SC_OP_SCOPE_BEGIN || op->kind == SC_OP_SCOPE_END) {
                fprintf(out, " scope#%u (vars=%u)", op->scope_id, op->scope_var_count);
            }
            fprintf(out, " @line %u\n", op->loc.line);
        }
        if (blk->succ_count > 0u) {
            fprintf(out, "    ->");
            for (uint32_t s = 0u; s < blk->succ_count; s++) {
                const ScEdge *ed = &blk->succs[s];
                const char *ek = ed->kind == SC_EDGE_TRUE ? "T:"
                                 : (ed->kind == SC_EDGE_FALSE ? "F:"
                                    : (ed->kind == SC_EDGE_CASE ? "case:"
                                       : (ed->kind == SC_EDGE_DEFAULT ? "default:" : "")));
                fprintf(out, " %sB%u", ek, ed->target);
            }
            fputc('\n', out);
        }
    }
}
