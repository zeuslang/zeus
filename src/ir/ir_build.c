#include "ir/ir_build_internal.h"

static bool ir_should_instrument_func(const IrBuilder *b, const ZeusFunc *ast_fn) {
    if (b == NULL || !b->instrument_functions || ast_fn == NULL || !ast_fn->is_defined ||
        ast_fn->is_no_instrument) {
        return false;
    }
    const char *nm = ast_fn->name.ptr;
    if (nm != NULL &&
        (strcmp(nm, "__cyg_profile_func_enter") == 0 ||
         strcmp(nm, "__cyg_profile_func_exit") == 0)) {
        return false;
    }
    return true;
}

static void emit_cyg_profile_call(IrBuilder *b, const char *hook_name) {
    if (b == NULL || b->fn == NULL || b->cur_ast_func == NULL ||
        !ir_should_instrument_func(b, b->cur_ast_func)) {
        return;
    }
    ZeusIrInst *this_fn = ir_alloc_inst(b->fn, IR_SYM_ADDR, IR_PTR);
    this_fn->sym = b->fn->name;
    uint32_t a0 = this_fn->id;
    ir_append_inst_b(b, a0);
    uint32_t a1 = emit_const_i(b, IR_PTR, 0u);

    uint32_t ap = zeus_ir_alloc_arg_pool(b->fn, 2u);
    b->fn->arg_pool[ap + 0u] = a0;
    b->fn->arg_pool[ap + 1u] = a1;

    ZeusIrCallInfo *ci = ZEUS_ARENA_NEW(b->arena, ZeusIrCallInfo);
    ci->arg_abis = ZEUS_ARENA_NEW_ARRAY(b->arena, ZeusAbiType, 2u);
    for (uint32_t k = 0u; k < 2u; k++) {
        ci->arg_abis[k].kind = ABI_SCALAR;
        ci->arg_abis[k].scalar_ty = IR_PTR;
        ci->arg_abis[k].size = b->target->ptr_size;
        ci->arg_abis[k].align = b->target->ptr_size;
    }
    ci->ret_abi.kind = ABI_SCALAR;
    ci->ret_abi.scalar_ty = IR_VOID;
    ci->fixed_arg_count = 2u;
    ci->is_variadic = false;

    ZeusIrInst *call = ir_alloc_inst(b->fn, IR_CALL, IR_VOID);
    call->sym = zeus_intern(b->interner, hook_name);
    call->arg_start = ap;
    call->arg_count = 2u;
    call->call_ret_ptr = ZEUS_IR_NONE;
    call->call = ci;
    ir_append_inst_b(b, call->id);
}

static void lower_stmt(IrBuilder *b, const ZeusStmt *st);

static ZeusStr make_label_addr_sym(IrBuilder *b, uint32_t fn_id, ZeusStr label) {
    char buf[128];
    int n = snprintf(buf, sizeof(buf), ".Lba_%u_%s", fn_id, label.ptr != NULL ? label.ptr : "");
    if (n < 0) { n = 0; }
    size_t len = (size_t)n < sizeof(buf) ? (size_t)n : sizeof(buf) - 1u;
    return zeus_intern_n(b->interner, buf, len);
}

void mark_func_needed(IrBuilder *b, const ZeusFunc *f) {
    if (b->needed_funcs != NULL && f != NULL && f->is_defined &&
        f->id < b->func_cap && !b->needed_funcs[f->id]) {
        b->needed_funcs[f->id] = 1u;
        b->func_queue[b->func_q_tail++] = f;
    }
}


uint32_t zeus_ir_new_block(ZeusIrFunc *fn) {
    if (fn->block_count >= fn->block_cap) {
        uint32_t next_cap = fn->block_cap != 0u ? fn->block_cap * 2u : 16u;
        ZeusIrBlock *next = (ZeusIrBlock *)realloc(fn->blocks, sizeof(ZeusIrBlock) * next_cap);
        ZEUS_ASSERT(next != NULL);
        fn->blocks = next;
        fn->block_cap = next_cap;
    }
    uint32_t id = fn->block_count++;
    fn->blocks[id].id = id;
    fn->blocks[id].first_inst = ZEUS_IR_NONE;
    fn->blocks[id].last_inst = ZEUS_IR_NONE;
    fn->blocks[id].addr_sym.ptr = NULL;
    fn->blocks[id].addr_sym.len = 0u;
    fn->blocks[id].addr_sym.hash = 0u;
    return id;
}

ZeusIrInst *zeus_ir_alloc_inst(ZeusIrFunc *fn, ZeusIrOp op, ZeusIrType ty) {
    if (fn->inst_count >= fn->inst_cap) {
        uint32_t next_cap = fn->inst_cap != 0u ? fn->inst_cap * 2u : 64u;
        ZeusIrInst *next = (ZeusIrInst *)realloc(fn->insts, sizeof(ZeusIrInst) * next_cap);
        ZEUS_ASSERT(next != NULL);
        fn->insts = next;
        fn->inst_cap = next_cap;
    }
    uint32_t id = fn->inst_count++;
    ZeusIrInst *ins = &fn->insts[id];
    memset(ins, 0, sizeof(*ins));
    ins->op = (uint8_t)op;
    ins->type = (uint8_t)ty;
    ins->id = id;
    ins->block_id = ZEUS_IR_NONE;
    ins->prev_inst = ZEUS_IR_NONE;
    ins->next_inst = ZEUS_IR_NONE;
    ins->a = ZEUS_IR_NONE;
    ins->b = ZEUS_IR_NONE;
    ins->c = ZEUS_IR_NONE;
    return ins;
}

void zeus_ir_append_inst(ZeusIrFunc *fn, uint32_t bb_id, uint32_t inst_id) {
    ZeusIrBlock *bb = &fn->blocks[bb_id];
    ZeusIrInst *ins = &fn->insts[inst_id];
    ins->block_id = bb_id;
    ins->prev_inst = bb->last_inst;
    ins->next_inst = ZEUS_IR_NONE;
    if (bb->last_inst == ZEUS_IR_NONE) {
        bb->first_inst = inst_id;
    } else {
        fn->insts[bb->last_inst].next_inst = inst_id;
    }
    bb->last_inst = inst_id;
}

void zeus_ir_prepend_inst(ZeusIrFunc *fn, uint32_t bb_id, uint32_t inst_id) {
    ZeusIrBlock *bb = &fn->blocks[bb_id];
    ZeusIrInst *ins = &fn->insts[inst_id];
    ins->block_id = bb_id;
    ins->prev_inst = ZEUS_IR_NONE;
    ins->next_inst = bb->first_inst;
    if (bb->first_inst == ZEUS_IR_NONE) {
        bb->last_inst = inst_id;
    } else {
        fn->insts[bb->first_inst].prev_inst = inst_id;
    }
    bb->first_inst = inst_id;
}

void zeus_ir_insert_before(ZeusIrFunc *fn, uint32_t target_inst_id, uint32_t new_inst_id) {
    ZeusIrInst *tgt = &fn->insts[target_inst_id];
    ZeusIrInst *ins = &fn->insts[new_inst_id];
    uint32_t bb_id = tgt->block_id;
    ZEUS_ASSERT(bb_id != ZEUS_IR_NONE);
    ZeusIrBlock *bb = &fn->blocks[bb_id];

    ins->block_id = bb_id;
    ins->prev_inst = tgt->prev_inst;
    ins->next_inst = target_inst_id;
    if (tgt->prev_inst == ZEUS_IR_NONE) {
        bb->first_inst = new_inst_id;
    } else {
        fn->insts[tgt->prev_inst].next_inst = new_inst_id;
    }
    tgt->prev_inst = new_inst_id;
}

void zeus_ir_unlink_inst(ZeusIrFunc *fn, uint32_t inst_id) {
    ZeusIrInst *ins = &fn->insts[inst_id];
    if (ins->block_id == ZEUS_IR_NONE) {
        return;
    }
    ZeusIrBlock *bb = &fn->blocks[ins->block_id];
    if (ins->prev_inst == ZEUS_IR_NONE) {
        bb->first_inst = ins->next_inst;
    } else {
        fn->insts[ins->prev_inst].next_inst = ins->next_inst;
    }
    if (ins->next_inst == ZEUS_IR_NONE) {
        bb->last_inst = ins->prev_inst;
    } else {
        fn->insts[ins->next_inst].prev_inst = ins->prev_inst;
    }
    ins->block_id = ZEUS_IR_NONE;
    ins->prev_inst = ZEUS_IR_NONE;
    ins->next_inst = ZEUS_IR_NONE;
}

uint32_t zeus_ir_alloc_arg_pool(ZeusIrFunc *fn, uint32_t count) {
    if (fn->arg_pool_count + count > fn->arg_pool_cap) {
        uint32_t next_cap = fn->arg_pool_cap != 0u ? fn->arg_pool_cap * 2u : 32u;
        while (next_cap < fn->arg_pool_count + count) {
            next_cap *= 2u;
        }
        uint32_t *next = (uint32_t *)realloc(fn->arg_pool, sizeof(uint32_t) * next_cap);
        ZEUS_ASSERT(next != NULL);
        fn->arg_pool = next;
        fn->arg_pool_cap = next_cap;
    }
    uint32_t start = fn->arg_pool_count;
    fn->arg_pool_count += count;
    return start;
}


void ir_record_line(ZeusIrFunc *fn, uint32_t id, uint32_t line) {
    if (line == 0u) { return; }
    if (id >= fn->inst_lines_cap) {
        uint32_t nc = fn->inst_lines_cap != 0u ? fn->inst_lines_cap * 2u : 64u;
        while (nc <= id) { nc *= 2u; }
        uint32_t *nl = (uint32_t *)realloc(fn->inst_lines, (size_t)nc * sizeof(uint32_t));
        if (nl == NULL) { return; }
        memset(nl + fn->inst_lines_cap, 0, (size_t)(nc - fn->inst_lines_cap) * sizeof(uint32_t));
        fn->inst_lines = nl;
        fn->inst_lines_cap = nc;
    }
    fn->inst_lines[id] = line;
}


uint32_t emit_const_f(IrBuilder *b, ZeusIrType ty, double val) {
    ZeusIrInst *ins = ir_emit_append_fast(b, IR_CONST_F, ty, ZEUS_IR_NONE, ZEUS_IR_NONE, ZEUS_IR_NONE);
    if (ty == IR_F32) {
        val = (double)(float)val;
    }
    ins->imm_f64 = val;
    ins->imm_u64 = (ty == IR_F32) ? (uint64_t)zeus_f32_to_u32((float)val) : zeus_f64_to_u64(val);
    return ins->id;
}


uint32_t emit_ptr_offset(IrBuilder *b, uint32_t ptr, uint64_t offset) {
    if (offset == 0u) {
        return ptr;
    }
    ZeusIrType pint = b->target->ptr_size == 8u ? IR_I64 : IR_I32;
    uint32_t pi = emit_inst(b, IR_PTRTOINT, pint, ptr, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t off = emit_const_i(b, pint, offset);
    uint32_t sum = emit_inst(b, IR_ADD, pint, pi, off, ZEUS_IR_NONE);
    return emit_inst(b, IR_INTTOPTR, IR_PTR, sum, ZEUS_IR_NONE, ZEUS_IR_NONE);
}

uint32_t emit_alloca_entry(IrBuilder *b, uint64_t size, uint32_t align) {
    ZeusIrInst *ins = ir_alloc_inst(b->fn, IR_ALLOCA, IR_PTR);
    ins->imm_u64 = size > 0u ? size : 1u;
    ins->a = align > 0u ? align : 1u;
    uint32_t id = ins->id;

    ZeusIrBlock *entry = &b->fn->blocks[0];
    ins->block_id = 0u;
    ins->prev_inst = ZEUS_IR_NONE;
    ins->next_inst = entry->first_inst;
    if (entry->first_inst == ZEUS_IR_NONE) {
        entry->last_inst = id;
    } else {
        b->fn->insts[entry->first_inst].prev_inst = id;
    }
    entry->first_inst = id;
    return id;
}

static uint32_t get_or_create_label_bb(IrBuilder *b, ZeusStr name) {
    for (LabelEntry *e = b->labels; e != NULL; e = e->next) {
        if (e->name.ptr == name.ptr) {
            return e->bb_id;
        }
    }
    LabelEntry *e = ZEUS_ARENA_NEW(b->arena, LabelEntry);
    e->name = name;
    e->bb_id = ir_new_block(b->fn);
    if (b->fn->has_indirect_br) {
        b->fn->blocks[e->bb_id].addr_sym = make_label_addr_sym(b, b->cur_ast_fn_id, name);
    }
    e->next = b->labels;
    b->labels = e;
    return e->bb_id;
}

static size_t case_ptr_hash(const ZeusStmt *p) {
    uintptr_t v = (uintptr_t)p;
    v ^= v >> 16;
    v *= (uintptr_t)0x45d9f3bu;
    v ^= v >> 16;
    return (size_t)v;
}

static void insert_case_bb(IrBuilder *b, const ZeusStmt *case_stmt, uint32_t bb_id) {
    if (b->case_ht_cap == 0u || (b->case_ht_cnt + 1u) * 2u > b->case_ht_cap) {
        uint32_t ncap = b->case_ht_cap != 0u ? b->case_ht_cap * 2u : 32u;
        const ZeusStmt **nk = ZEUS_ARENA_NEW_ARRAY(b->arena, const ZeusStmt *, ncap);
        uint32_t *nv = ZEUS_ARENA_NEW_ARRAY(b->arena, uint32_t, ncap);
        uint32_t mask = ncap - 1u;
        for (uint32_t i = 0u; i < b->case_ht_cap; i++) {
            if (b->case_ht_keys[i] != NULL) {
                uint32_t slot = (uint32_t)case_ptr_hash(b->case_ht_keys[i]) & mask;
                while (nk[slot] != NULL) { slot = (slot + 1u) & mask; }
                nk[slot] = b->case_ht_keys[i];
                nv[slot] = b->case_ht_vals[i];
            }
        }
        b->case_ht_keys = nk;
        b->case_ht_vals = nv;
        b->case_ht_cap = ncap;
    }
    uint32_t mask = b->case_ht_cap - 1u;
    uint32_t slot = (uint32_t)case_ptr_hash(case_stmt) & mask;
    while (b->case_ht_keys[slot] != NULL) {
        if (b->case_ht_keys[slot] == case_stmt) {
            b->case_ht_vals[slot] = bb_id;
            return;
        }
        slot = (slot + 1u) & mask;
    }
    b->case_ht_keys[slot] = case_stmt;
    b->case_ht_vals[slot] = bb_id;
    b->case_ht_cnt++;
}

static uint32_t find_case_bb(const IrBuilder *b, const ZeusStmt *case_stmt) {
    if (b->case_ht_cap == 0u) { return ZEUS_IR_NONE; }
    uint32_t mask = b->case_ht_cap - 1u;
    uint32_t slot = (uint32_t)case_ptr_hash(case_stmt) & mask;
    while (b->case_ht_keys[slot] != NULL) {
        if (b->case_ht_keys[slot] == case_stmt) {
            return b->case_ht_vals[slot];
        }
        slot = (slot + 1u) & mask;
    }
    return ZEUS_IR_NONE;
}


ZeusStr intern_rodata_string_aligned(IrBuilder *b, ZeusStr str, uint32_t align) {
    char sym_buf[32];
    (void)snprintf(sym_buf, sizeof(sym_buf), ".Lstr.%u", b->mod->rodata_count);
    ZeusStr sym = zeus_intern(b->interner, sym_buf);

    uint32_t len_with_nul = str.len + 1u;
    uint8_t *copy = (uint8_t *)zeus_arena_alloc_aligned(b->arena, len_with_nul, 1u);
    ZEUS_ASSERT(copy != NULL);
    if (str.len > 0u) {
        memcpy(copy, str.ptr, str.len);
    }
    copy[str.len] = 0u;

    ZeusIrData *d = ZEUS_ARENA_NEW(b->arena, ZeusIrData);
    d->name = sym;
    d->bytes = copy;
    d->len = len_with_nul;
    d->align = align > 0u ? align : 1u;
    d->is_static = true;
    d->is_defined = true;
    d->is_rodata = true;
    if (b->mod->rodata_tail == NULL) {
        b->mod->rodata = d;
        b->mod->rodata_tail = d;
    } else {
        b->mod->rodata_tail->next = d;
        b->mod->rodata_tail = d;
    }
    b->mod->rodata_count++;
    return sym;
}

/* ---------- Static Global Initializer Serialization ---------- */

static bool eval_const_float(const ZeusExpr *e, double *out) {
    if (e == NULL) { return false; }
    if (e->kind == EXPR_FLOAT_LIT) { *out = e->float_val; return true; }
    if (e->kind == EXPR_VAR && e->var != NULL && e->var->is_constexpr && e->var->has_const_fval) {
        *out = e->var->const_fval;
        return true;
    }
    if (e->kind == EXPR_GLOBAL && e->global != NULL && e->global->is_constexpr && e->global->has_const_fval) {
        *out = e->global->const_fval;
        return true;
    }
    if (e->kind == EXPR_INT_LIT) {
        *out = e->type->is_unsigned ? (double)e->int_val : (double)(int64_t)e->int_val;
        return true;
    }
    if (e->type != NULL && zeus_type_is_integer(e->type)) {
        if (is_int128(e->type)) {
            ZeusU128 uv128 = {0u, 0u};
            bool u128_u = false;
            if (zeus_eval_const_i128(e, NULL, &uv128, &u128_u)) {
                if (!e->type->is_unsigned && (uv128.hi >> 63) != 0u) {
                    uint64_t nlo = 0u - uv128.lo;
                    uint64_t nhi = 0u - uv128.hi - (uv128.lo != 0u ? 1u : 0u);
                    *out = -((double)nhi * 18446744073709551616.0 + (double)nlo);
                } else {
                    *out = (double)uv128.hi * 18446744073709551616.0 + (double)uv128.lo;
                }
                return true;
            }
        }
        int64_t iv = 0;
        if (zeus_eval_const_int(e, NULL, &iv)) {
            *out = e->type->is_unsigned ? (double)(uint64_t)iv : (double)iv;
            return true;
        }
    }
    if (e->kind == EXPR_UNARY && e->unary.op == UN_POS) {
        return eval_const_float(e->unary.operand, out);
    }
    if (e->kind == EXPR_UNARY && e->unary.op == UN_NEG) {
        double v = 0.0;
        if (!eval_const_float(e->unary.operand, &v)) { return false; }
        *out = -v;
        return true;
    }
    if (e->kind == EXPR_CAST) {
        if (!eval_const_float(e->cast.operand, out)) { return false; }
        if (e->type != NULL && e->type->kind == TY_FLOAT) {
            *out = (double)(float)(*out);
        } else if (e->type != NULL && e->type->kind == TY_F16) {
            *out = (double)zeus_f16_bits_to_f32(zeus_f32_to_f16_bits((float)(*out)));
        }
        return true;
    }
    if (e->kind == EXPR_TERNARY) {
        int64_t cond = 0;
        if (!zeus_eval_const_int(e->ternary.cond, NULL, &cond)) { return false; }
        return eval_const_float(cond != 0 ? e->ternary.then_expr : e->ternary.else_expr, out);
    }
    if (e->kind == EXPR_BINARY) {
        double lv = 0.0, rv = 0.0;
        if (!eval_const_float(e->binary.lhs, &lv) || !eval_const_float(e->binary.rhs, &rv)) {
            return false;
        }
        if (e->type != NULL && e->type->kind == TY_FLOAT) {
            float lf = (float)lv, rf = (float)rv, res = 0.0f;
            switch (e->binary.op) {
                case BIN_ADD: res = lf + rf; break;
                case BIN_SUB: res = lf - rf; break;
                case BIN_MUL: res = lf * rf; break;
                case BIN_DIV: res = lf / rf; break;
                default: return false;
            }
            *out = (double)res;
            return true;
        }
        switch (e->binary.op) {
            case BIN_ADD: *out = lv + rv; return true;
            case BIN_SUB: *out = lv - rv; return true;
            case BIN_MUL: *out = lv * rv; return true;
            case BIN_DIV: *out = lv / rv; return true;
            default: return false;
        }
    }
    return false;
}

static uint64_t calc_global_init_size(const ZeusInit *init) {
    if (init == NULL) { return 0u; }
    uint64_t sz = init->type != NULL ? init->type->size : 0u;
    if (init->kind == INIT_STR) {
        uint64_t slen = (uint64_t)init->str_val.len + 1u;
        if (sz == 0u) { sz = slen; }
        return sz;
    }
    if (init->kind == INIT_EXPR && init->expr != NULL &&
        init->expr->kind == EXPR_COMPOUND_LIT && init->expr->compound_lit.init != NULL) {
        uint64_t cl_sz = calc_global_init_size(init->expr->compound_lit.init);
        return cl_sz > sz ? cl_sz : sz;
    }
    if (init->kind == INIT_LIST) {
        for (const ZeusInitItem *it = init->items; it != NULL; it = it->next) {
            uint64_t sub_sz = calc_global_init_size(it->value);
            if (it->offset + sub_sz > sz) {
                sz = it->offset + sub_sz;
            }
        }
    }
    return sz;
}

static void serialize_global_init(IrBuilder *b, uint8_t *buf, uint64_t buf_size, uint64_t base_off,
                                  const ZeusInit *init, ZeusIrDataReloc **relocs_head);

static bool extract_addr_const(IrBuilder *b, const ZeusExpr *e, ZeusStr *out_sym, int64_t *out_addend) {
    if (e == NULL) { return false; }
    if (e->kind == EXPR_CAST) {
        return extract_addr_const(b, e->cast.operand, out_sym, out_addend);
    }
    if (e->kind == EXPR_STR_LIT) {
        uint32_t al = (e->type != NULL && e->type->base != NULL && e->type->base->align > 1u)
                          ? e->type->base->align
                          : 1u;
        *out_sym = intern_rodata_string_aligned(b, e->str_val, al);
        *out_addend = 0;
        return true;
    }
    if (e->kind == EXPR_STR_LIT) {
        return lower_expr(b, e);
    }
    if (e->kind == EXPR_FUNC_REF) {
        mark_func_needed(b, e->func_ref);
        *out_sym = e->func_ref->asm_name.ptr != NULL ? e->func_ref->asm_name : e->func_ref->name;
        *out_addend = 0;
        return true;
    }
    if (e->kind == EXPR_LABEL_ADDR && e->label_addr.owner_func != NULL) {
        *out_sym = make_label_addr_sym(b, e->label_addr.owner_func->id, e->label_addr.name);
        *out_addend = 0;
        return true;
    }
    if (e->kind == EXPR_UNARY && e->unary.op == UN_ADDR) {
        const ZeusExpr *sub = e->unary.operand;
        if (sub->kind == EXPR_STR_LIT) {
            return extract_addr_const(b, sub, out_sym, out_addend);
        }
        if (sub->kind == EXPR_UNARY && sub->unary.op == UN_DEREF) {
            return extract_addr_const(b, sub->unary.operand, out_sym, out_addend);
        }
        if (sub->kind == EXPR_MEMBER) {
            if (sub->member.is_arrow) {
                if (extract_addr_const(b, sub->member.base, out_sym, out_addend)) {
                    *out_addend += (int64_t)sub->member.total_offset;
                    return true;
                }
                return false;
            }
            ZeusExpr addr_base;
            addr_base.kind = EXPR_UNARY;
            addr_base.unary.op = UN_ADDR;
            addr_base.unary.operand = sub->member.base;
            if (extract_addr_const(b, &addr_base, out_sym, out_addend)) {
                *out_addend += (int64_t)sub->member.total_offset;
                return true;
            }
            return false;
        }
        if (sub->kind == EXPR_GLOBAL) {
            if (sub->global->is_tls) {
                zeus_diag_emit(b->diags, ZEUS_DIAG_ERROR, e->loc,
                              "cannot initialize static object with address of thread-local variable");
                b->had_error = true;
                return false;
            }
            *out_sym = sub->global->name;
            *out_addend = 0;
            return true;
        }
        if (sub->kind == EXPR_VAR && sub->var->static_global != NULL) {
            if (sub->var->static_global->is_tls) {
                zeus_diag_emit(b->diags, ZEUS_DIAG_ERROR, e->loc,
                              "cannot initialize static object with address of thread-local variable");
                b->had_error = true;
                return false;
            }
            *out_sym = sub->var->static_global->name;
            *out_addend = 0;
            return true;
        }
        if (sub->kind == EXPR_FUNC_REF) {
            mark_func_needed(b, sub->func_ref);
            *out_sym = sub->func_ref->asm_name.ptr != NULL ? sub->func_ref->asm_name : sub->func_ref->name;
            *out_addend = 0;
            return true;
        }
        if (sub->kind == EXPR_COMPOUND_LIT) {
            uint32_t clit_id = b->clit_counter++;
            char cname[64];
            (void)snprintf(cname, sizeof(cname), ".Lclit_%u", clit_id);
            ZeusStr sym = zeus_intern(b->interner, cname);
            uint64_t csz = sub->type->size;
            uint64_t isz = calc_global_init_size(sub->compound_lit.init);
            if (isz > csz) { csz = isz; }
            uint32_t sz = (uint32_t)(csz > 0u ? csz : 1u);
            ZeusIrData *gd = ZEUS_ARENA_NEW(b->arena, ZeusIrData);
            gd->name = sym;
            gd->len = sz;
            gd->align = sub->type->align > 0u ? sub->type->align : 1u;
            gd->is_static = true;
            gd->is_defined = true;
            gd->is_rodata = false;
            uint8_t *buf = (uint8_t *)zeus_arena_alloc_zero_aligned(b->arena, sz, 8u);
            ZEUS_ASSERT(buf != NULL);
            serialize_global_init(b, buf, sz, 0u, sub->compound_lit.init, &gd->relocs);
            gd->bytes = buf;
            if (b->mod->globals_tail == NULL) {
                b->mod->globals = gd;
                b->mod->globals_tail = gd;
            } else {
                b->mod->globals_tail->next = gd;
                b->mod->globals_tail = gd;
            }
            b->mod->global_count++;
            *out_sym = sym;
            *out_addend = 0;
            return true;
        }
    }
    if (e->kind == EXPR_BINARY && (e->binary.op == BIN_ADD || e->binary.op == BIN_SUB)) {
        ZeusStr sym = {NULL, 0u, 0u};
        int64_t addend = 0;
        int64_t off = 0;
        if (extract_addr_const(b, e->binary.lhs, &sym, &addend) &&
            zeus_eval_const_int(e->binary.rhs, NULL, &off)) {
            *out_sym = sym;
            *out_addend = e->binary.op == BIN_ADD ? (addend + off) : (addend - off);
            return true;
        }
    }
    return false;
}

static bool eval_global_const_int(IrBuilder *b, const ZeusExpr *e, int64_t *out) {
    if (e == NULL) { return false; }
    if (zeus_eval_const_int(e, NULL, out)) { return true; }
    if (e->kind == EXPR_CAST) {
        return eval_global_const_int(b, e->cast.operand, out);
    }
    if (e->kind == EXPR_UNARY) {
        int64_t v = 0;
        if (!eval_global_const_int(b, e->unary.operand, &v)) { return false; }
        if (e->unary.op == UN_POS) { *out = v; return true; }
        if (e->unary.op == UN_NEG) { *out = (int64_t)(0u - (uint64_t)v); return true; }
        if (e->unary.op == UN_BITNOT) { *out = (int64_t)(~(uint64_t)v); return true; }
        return false;
    }
    if (e->kind == EXPR_BINARY) {
        if (e->binary.op == BIN_SUB) {
            ZeusStr lsym = {NULL, 0u, 0u}, rsym = {NULL, 0u, 0u};
            int64_t ladd = 0, radd = 0;
            if (extract_addr_const(b, e->binary.lhs, &lsym, &ladd) &&
                extract_addr_const(b, e->binary.rhs, &rsym, &radd) &&
                lsym.ptr != NULL && lsym.ptr == rsym.ptr) {
                *out = ladd - radd;
                return true;
            }
        }
        int64_t l = 0, r = 0;
        if (!eval_global_const_int(b, e->binary.lhs, &l) ||
            !eval_global_const_int(b, e->binary.rhs, &r)) {
            return false;
        }
        switch (e->binary.op) {
            case BIN_ADD: *out = (int64_t)((uint64_t)l + (uint64_t)r); return true;
            case BIN_SUB: *out = (int64_t)((uint64_t)l - (uint64_t)r); return true;
            case BIN_MUL: *out = (int64_t)((uint64_t)l * (uint64_t)r); return true;
            case BIN_DIV:
                if (r == 0) { return false; }
                *out = (l == INT64_MIN && r == -1) ? INT64_MIN : (l / r);
                return true;
            case BIN_SHR: {
                uint32_t sh = (uint32_t)((uint64_t)r & 63u);
                if (l >= 0) {
                    *out = (int64_t)((uint64_t)l >> sh);
                } else {
                    uint64_t u = (uint64_t)l;
                    uint64_t sign_fill = sh == 0u ? 0u : (~UINT64_C(0) << (64u - sh));
                    *out = (int64_t)((u >> sh) | sign_fill);
                }
                return true;
            }
            case BIN_SHL:
                *out = (int64_t)((uint64_t)l << ((uint64_t)r & 63u));
                return true;
            default: return false;
        }
    }
    return false;
}

static void clear_relocs_in_range(ZeusIrDataReloc **relocs_head, uint64_t start, uint64_t end) {
    ZeusIrDataReloc **pp = relocs_head;
    while (*pp != NULL) {
        ZeusIrDataReloc *cur = *pp;
        if (cur->offset >= start && cur->offset < end) {
            *pp = cur->next;
        } else {
            pp = &cur->next;
        }
    }
}

static void serialize_global_init(IrBuilder *b, uint8_t *buf, uint64_t buf_size, uint64_t base_off,
                                  const ZeusInit *init, ZeusIrDataReloc **relocs_head) {
    if (init == NULL) {
        return;
    }
    if (init->kind == INIT_STR) {
        uint64_t max_copy = init->type->size;
        if (base_off + max_copy > buf_size) { max_copy = buf_size - base_off; }
        if (max_copy > 0u) {
            memset(buf + base_off, 0, (size_t)max_copy);
            clear_relocs_in_range(relocs_head, base_off, base_off + max_copy);
        }
        uint64_t n = init->str_val.len < max_copy ? init->str_val.len : max_copy;
        if (n > 0u) {
            memcpy(buf + base_off, init->str_val.ptr, (size_t)n);
        }
        return;
    }
    if (init->kind == INIT_LIST) {
        /* C11 6.7.9p19: re-initializing an aggregate subobject with `{ ... }` zeroes it first */
        if (init->type != NULL && init->type->size > 0u && base_off < buf_size) {
            uint64_t clr = init->type->size;
            if (base_off + clr > buf_size) { clr = buf_size - base_off; }
            memset(buf + base_off, 0, (size_t)clr);
            clear_relocs_in_range(relocs_head, base_off, base_off + clr);
        }
        for (const ZeusInitItem *it = init->items; it != NULL; it = it->next) {
            if (it->field != NULL && it->field->is_bitfield && it->value->kind == INIT_EXPR) {
                int64_t iv = 0;
                if (zeus_eval_const_int(it->value->expr, b->diags, &iv)) {
                    uint64_t off = base_off + it->offset;
                    uint32_t boff = it->field->bit_offset;
                    uint32_t bwid = it->field->bit_width;
                    uint64_t mask = (bwid >= 64u) ? UINT64_MAX : ((UINT64_C(1) << bwid) - 1u);
                    uint64_t uval = (uint64_t)iv & mask;
                    if (it->field->is_packed_bf) {
                        uint32_t nbytes = (boff + bwid + 7u) / 8u;
                        for (uint32_t k = 0u; k < nbytes && off + k < buf_size; k++) {
                            uint32_t lo = (k == 0u) ? boff : 0u;
                            uint32_t hi = ((k + 1u) * 8u <= boff + bwid) ? 8u : (boff + bwid - k * 8u);
                            uint32_t cnt = hi - lo;
                            uint8_t bmask = (uint8_t)(((1u << cnt) - 1u) << lo);
                            uint32_t sshift = (k == 0u) ? 0u : (k * 8u - boff);
                            uint8_t bits = (uint8_t)(((uval >> sshift) << lo) & bmask);
                            buf[off + k] = (uint8_t)((buf[off + k] & (uint8_t)~bmask) | bits);
                        }
                    } else {
                        uint64_t sz = it->field->type->size;
                        if (off + sz <= buf_size) {
                            uint64_t cur = 0u;
                            for (uint64_t k = 0u; k < sz; k++) {
                                cur |= ((uint64_t)buf[off + k]) << (k * 8u);
                            }
                            cur &= ~(mask << boff);
                            cur |= (uval << boff);
                            for (uint64_t k = 0u; k < sz; k++) {
                                buf[off + k] = (uint8_t)((cur >> (k * 8u)) & 0xffu);
                            }
                        }
                    }
                }
            } else {
                serialize_global_init(b, buf, buf_size, base_off + it->offset,
                                      it->value, relocs_head);
            }
        }
        return;
    }

    /* INIT_EXPR */
    const ZeusExpr *e = init->expr;
    if (e != NULL && e->kind == EXPR_COMPOUND_LIT && e->compound_lit.init != NULL) {
        serialize_global_init(b, buf, buf_size, base_off, e->compound_lit.init, relocs_head);
        return;
    }
    uint64_t sz = init->type->size;
    if (base_off + sz > buf_size) {
        return;
    }
    if (zeus_type_is_float(init->type)) {
        double fv = 0.0;
        if (eval_const_float(e, &fv)) {
            if (sz == 2u) {
                zeus_write_le16(buf + base_off, zeus_f32_to_f16_bits((float)fv));
            } else if (sz == 4u) {
                zeus_write_le32(buf + base_off, zeus_f32_to_u32((float)fv));
            } else if (sz == 16u) {
                if (b->target->arch == ZEUS_ARCH_ARM64 || b->target->arch == ZEUS_ARCH_RISCV64) {
                    uint64_t lo = 0u, hi = 0u;
                    f64_to_f128(fv, &lo, &hi);
                    zeus_write_le64(buf + base_off, lo);
                    zeus_write_le64(buf + base_off + 8u, hi);
                } else {
                    f64_to_f80(fv, buf + base_off);
                }
            } else {
                zeus_write_le64(buf + base_off, zeus_f64_to_u64(fv));
            }
            return;
        }
    }
    ZeusStr sym = {NULL, 0u, 0u};
    int64_t addend = 0;
    if (init->type->kind == TY_PTR && extract_addr_const(b, e, &sym, &addend)) {
        ZeusIrDataReloc *r = ZEUS_ARENA_NEW(b->arena, ZeusIrDataReloc);
        r->offset = base_off;
        r->sym = sym;
        r->addend = addend;
        r->next = *relocs_head;
        *relocs_head = r;
        return;
    }
    if (is_int128(init->type) && sz == 16u) {
        ZeusU128 uv128 = {0u, 0u};
        bool u128_u = false;
        if (zeus_eval_const_i128(e, NULL, &uv128, &u128_u)) {
            zeus_write_le64(buf + base_off, uv128.lo);
            zeus_write_le64(buf + base_off + 8u, uv128.hi);
            return;
        }
    }
    int64_t iv = 0;
    if (eval_global_const_int(b, e, &iv)) {
        uint64_t uv = (uint64_t)iv;
        if (sz == 1u) { buf[base_off] = (uint8_t)(uv & 0xffu); }
        else if (sz == 2u) { zeus_write_le16(buf + base_off, (uint16_t)(uv & 0xffffu)); }
        else if (sz == 4u) { zeus_write_le32(buf + base_off, (uint32_t)(uv & 0xffffffffu)); }
        else if (sz == 8u) { zeus_write_le64(buf + base_off, uv); }
    }
}

/* ---------- Expression & Statement Lowering ---------- */


static bool is_pure_zero_expr(const ZeusExpr *e) {
    if (e == NULL) { return false; }
    while (e->kind == EXPR_CAST && e->cast.operand != NULL) {
        if (e->type != NULL && (e->type->kind == TY_FLOAT || e->type->kind == TY_DOUBLE ||
                                e->type->kind == TY_LDOUBLE)) {
            break;
        }
        e = e->cast.operand;
    }
    if (e->kind == EXPR_INT_LIT && e->int_val == 0u) {
        return true;
    }
    if (e->kind == EXPR_FLOAT_LIT) {
        uint64_t bits = 0u;
        double dv = e->float_val;
        memcpy(&bits, &dv, sizeof(bits));
        return bits == 0u;
    }
    return false;
}

static ZeusIrType vec_type_to_ir(const ZeusType *ty, const ZeusTarget *target) {
    if (ty == NULL || ty->kind != TY_VECTOR || ty->base == NULL) {
        return IR_VOID;
    }
    if (ty->size == 16u) {
        if (ty->base->kind == TY_FLOAT)  { return IR_V4F32; }
        if (ty->base->kind == TY_DOUBLE) { return IR_V2F64; }
        if (ty->base->size == 1u) { return IR_V16I8; }
        if (ty->base->size == 2u) { return IR_V8I16; }
        if (ty->base->size == 4u) { return IR_V4I32; }
        if (ty->base->size == 8u) { return IR_V2I64; }
    } else if (ty->size == 32u && target != NULL && target->arch == ZEUS_ARCH_X86_64) {
        if (ty->base->kind == TY_FLOAT)  { return IR_V8F32; }
        if (ty->base->kind == TY_DOUBLE) { return IR_V4F64; }
        if (ty->base->size == 1u) { return IR_V32I8; }
        if (ty->base->size == 2u) { return IR_V16I16; }
        if (ty->base->size == 4u) { return IR_V8I32; }
        if (ty->base->size == 8u) { return IR_V4I64; }
    }
    return IR_VOID;
}

static bool is_vec64_type(const ZeusType *ty) {
    return ty != NULL && ty->kind == TY_VECTOR && ty->size == 8u && ty->base != NULL;
}

static void emit_copy_typed(IrBuilder *b, uint32_t dst_ptr, uint32_t src_ptr, const ZeusType *ty) {
    ZeusIrType vty = vec_type_to_ir(ty, b->target);
    if (vty != IR_VOID) {
        uint32_t vv = emit_inst(b, IR_VLOAD, vty, src_ptr, ZEUS_IR_NONE, ZEUS_IR_NONE);
        (void)emit_inst(b, IR_VSTORE, IR_VOID, dst_ptr, vv, ZEUS_IR_NONE);
        return;
    }
    if (is_vec64_type(ty)) {
        uint32_t dv = emit_inst(b, IR_LOAD, IR_F64, src_ptr, ZEUS_IR_NONE, ZEUS_IR_NONE);
        (void)emit_inst(b, IR_STORE, IR_VOID, dst_ptr, dv, ZEUS_IR_NONE);
        return;
    }
    emit_copy_mem(b, dst_ptr, src_ptr, ty->size);
}

static void lower_init_to_addr_impl(IrBuilder *b, uint32_t addr, const ZeusInit *init,
                                    bool already_zeroed) {
    if (init == NULL) {
        return;
    }
    if (init->kind == INIT_EXPR) {
        if (already_zeroed && !is_mem_value(init->type) && is_pure_zero_expr(init->expr)) {
            return;
        }
        if (is_mem_value(init->type)) {
            uint32_t src_addr = lower_expr(b, init->expr);
            emit_copy_typed(b, addr, src_addr, init->type);
        } else {
            uint32_t v = lower_expr(b, init->expr);
            (void)emit_inst(b, IR_STORE, IR_VOID, addr, v, ZEUS_IR_NONE);
        }
        return;
    }
    if (init->kind == INIT_STR) {
        if (!already_zeroed) {
            emit_zero_mem(b, addr, init->type->size);
        }
        uint64_t n = init->str_val.len < init->type->size ? init->str_val.len : init->type->size;
        for (uint64_t i = 0u; i < n; i++) {
            uint32_t p = emit_ptr_offset(b, addr, i);
            uint32_t c = emit_const_i(b, IR_I8, (uint8_t)init->str_val.ptr[i]);
            (void)emit_inst(b, IR_STORE, IR_VOID, p, c, ZEUS_IR_NONE);
        }
        return;
    }
    /* Fast flat-struct exact field init: if TY_STRUCT has zero padding, <= 64B, <= 16 fields,
     * and every field is a non-bitfield scalar (1/2/4/8B), emit direct per-field stores
     * (explicit 0 for omitted fields) instead of blanket emit_zero_mem + redundant overwrites! */
    if (!already_zeroed && init->type != NULL && init->type->kind == TY_STRUCT &&
        init->type->size > 0u && init->type->size <= 64u && init->type->fields != NULL) {
        const ZeusField *flist[16];
        uint32_t fcnt = 0u;
        uint64_t expected_off = 0u;
        bool flat_ok = true;
        for (const ZeusField *f = init->type->fields; f != NULL; f = f->next) {
            if (fcnt >= 16u || f->is_bitfield || f->type == NULL ||
                is_mem_value(f->type) || f->type->is_atomic || f->type->is_volatile ||
                f->offset != expected_off ||
                (f->type->size != 1u && f->type->size != 2u &&
                 f->type->size != 4u && f->type->size != 8u)) {
                flat_ok = false;
                break;
            }
            flist[fcnt++] = f;
            expected_off += f->type->size;
        }
        if (flat_ok && expected_off == init->type->size && fcnt > 0u) {
            const ZeusInit *fvals[16];
            memset(fvals, 0, sizeof(fvals));
            bool items_ok = true;
            for (const ZeusInitItem *it = init->items; it != NULL; it = it->next) {
                bool matched = false;
                for (uint32_t fi = 0u; fi < fcnt; fi++) {
                    if (it->offset == flist[fi]->offset &&
                        it->value != NULL && it->value->kind == INIT_EXPR &&
                        it->value->type != NULL && it->value->type->size == flist[fi]->type->size) {
                        /* Reject duplicate overrides of the same field with side effects */
                        if (fvals[fi] != NULL) { items_ok = false; }
                        fvals[fi] = it->value;
                        matched = true;
                        break;
                    }
                }
                if (!matched || !items_ok) { items_ok = false; break; }
            }
            if (items_ok) {
                for (uint32_t fi = 0u; fi < fcnt; fi++) {
                    uint32_t elem_addr = emit_ptr_offset(b, addr, flist[fi]->offset);
                    if (fvals[fi] != NULL) {
                        uint32_t v = lower_expr(b, fvals[fi]->expr);
                        (void)emit_inst(b, IR_STORE, IR_VOID, elem_addr, v, ZEUS_IR_NONE);
                    } else {
                        ZeusIrType fty = ast_type_to_ir(flist[fi]->type);
                        uint32_t zv = zeus_ir_type_is_float(fty)
                                          ? emit_const_f(b, fty, 0.0)
                                          : emit_const_i(b, fty, 0u);
                        (void)emit_inst(b, IR_STORE, IR_VOID, elem_addr, zv, ZEUS_IR_NONE);
                    }
                }
                return;
            }
        }
    }
    if (!already_zeroed) {
        emit_zero_mem(b, addr, init->type->size);
    }
    uint64_t high_water = 0u;
    for (const ZeusInitItem *it = init->items; it != NULL; it = it->next) {
        uint64_t item_sz = (it->value != NULL && it->value->type != NULL) ? it->value->type->size : 0u;
        bool child_zeroed = (it->offset >= high_water);
        uint64_t item_end = 0u;
        if (zeus_add_u64(it->offset, item_sz, &item_end) && item_end > high_water) {
            high_water = item_end;
        } else if (item_sz == 0u && it->offset > high_water) {
            high_water = it->offset;
        }
        uint32_t elem_addr = emit_ptr_offset(b, addr, it->offset);
        if (it->field != NULL && it->field->is_bitfield && it->value->kind == INIT_EXPR) {
            if (child_zeroed && is_pure_zero_expr(it->value->expr)) {
                continue;
            }
            uint32_t v = lower_expr(b, it->value->expr);
            bool bf_vol = (init->type != NULL && init->type->is_volatile) ||
                          (it->field->type != NULL && it->field->type->is_volatile);
            emit_bitfield_store(b, elem_addr, it->field, v, bf_vol);
        } else {
            lower_init_to_addr_impl(b, elem_addr, it->value, child_zeroed);
        }
    }
}

static void lower_init_to_addr(IrBuilder *b, uint32_t addr, const ZeusInit *init) {
    lower_init_to_addr_impl(b, addr, init, false);
}

/* ---------- Safe C Runtime Hardening Helpers (S1) ---------- */


uint32_t lower_lvalue_addr(IrBuilder *b, const ZeusExpr *e) {
    if (e->kind == EXPR_VAR) {
        if (e->var->static_global != NULL) {
            ZeusIrOp aop = e->var->static_global->is_tls ? IR_TLS_ADDR : IR_GLOBAL_ADDR;
            ZeusIrInst *ins = ir_alloc_inst(b->fn, aop, IR_PTR);
            ins->sym = e->var->static_global->name;
            uint32_t id = ins->id;
            ir_append_inst_b(b, id);
            return id;
        }
        ZEUS_ASSERT(e->var->id < b->local_count);
        return b->local_allocas[e->var->id];
    }
    if (e->kind == EXPR_GLOBAL) {
        ZeusIrOp aop = e->global->is_tls ? IR_TLS_ADDR : IR_GLOBAL_ADDR;
        ZeusIrInst *ins = ir_alloc_inst(b->fn, aop, IR_PTR);
        ins->sym = e->global->name;
        uint32_t id = ins->id;
        ir_append_inst_b(b, id);
        return id;
    }
    if (e->kind == EXPR_UNARY && e->unary.op == UN_DEREF) {
        return lower_deref_ptr_checked(b, e->unary.operand, e->type, e->safec_flags, e->loc);
    }
    if (e->kind == EXPR_MEMBER) {
        uint32_t base_addr = e->member.is_arrow
                                 ? lower_deref_ptr_checked(b, e->member.base,
                                                           e->member.base->type != NULL ? e->member.base->type->base : NULL,
                                                           e->safec_flags, e->loc)
                                 : lower_lvalue_addr(b, e->member.base);
        return emit_ptr_offset(b, base_addr, e->member.total_offset);
    }
    if (e->kind == EXPR_COMPOUND_LIT) {
        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
        lower_init_to_addr(b, slot, e->compound_lit.init);
        return slot;
    }
    if (e->kind == EXPR_STR_LIT) {
        return lower_expr(b, e);
    }
    if (e->kind == EXPR_FUNC_REF) {
        mark_func_needed(b, e->func_ref);
        ZeusIrInst *ins = ir_alloc_inst(b->fn, IR_GLOBAL_ADDR, IR_PTR);
        ins->sym = e->func_ref->asm_name.ptr != NULL ? e->func_ref->asm_name : e->func_ref->name;
        uint32_t id = ins->id;
        ir_append_inst_b(b, id);
        return id;
    }
    /* Aggregate & 16-byte long double rvalues already produce a pointer to their temp slot */
    if (is_mem_value(e->type)) {
        return lower_expr(b, e);
    }
    zeus_diag_emit(b->diags, ZEUS_DIAG_ERROR, e->loc, "expression is not an assignable lvalue");
    b->had_error = true;
    return emit_alloca_entry(b, 8u, 8u);
}

uint32_t lower_binop_value(IrBuilder *b, ZeusBinOp op, const ZeusType *ty,
                                  uint32_t lhs, uint32_t rhs) {
    ZeusIrType ir_ty = ast_type_to_ir(ty);
    bool is_u = ty->is_unsigned || ty->kind == TY_PTR;

    if (ir_ty == IR_VOID) {
        ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
        zeus_diag_emit(b->diags, ZEUS_DIAG_ERROR, loc, "invalid void operand to binary operator");
        b->had_error = true;
        return emit_const_i(b, IR_I32, 0u);
    }

    if (is_int128(ty)) {
        return emit_i128_binop(b, op, ty->is_unsigned, lhs, rhs);
    }

    if (ty->kind == TY_VECTOR && ty->base != NULL && ty->base->size > 0u) {
        const ZeusType *ety = ty->base;
        ZeusIrType e_ir = ast_type_to_ir(ety);
        uint32_t dst_slot = emit_alloca_entry(b, ty->size, ty->align);
        uint64_t nlanes = ty->size / ety->size;
        for (uint64_t i = 0u; i < nlanes; i++) {
            uint64_t off = i * ety->size;
            uint32_t pa = emit_ptr_offset(b, lhs, off);
            uint32_t pb = emit_ptr_offset(b, rhs, off);
            uint32_t pd = emit_ptr_offset(b, dst_slot, off);
            uint32_t va = emit_inst(b, IR_LOAD, e_ir, pa, ZEUS_IR_NONE, ZEUS_IR_NONE);
            uint32_t vb = emit_inst(b, IR_LOAD, e_ir, pb, ZEUS_IR_NONE, ZEUS_IR_NONE);
            uint32_t vr = lower_binop_value(b, op, ety, va, vb);
            if (op >= BIN_EQ && op <= BIN_GE) {
                ZeusIrType mask_ir = (ety->size == 1u) ? IR_I8
                                   : (ety->size == 2u) ? IR_I16
                                   : (ety->size == 4u) ? IR_I32 : IR_I64;
                uint32_t z = emit_const_i(b, mask_ir, 0u);
                uint32_t m1 = emit_const_i(b, mask_ir, UINT64_MAX);
                vr = emit_inst(b, IR_SELECT, mask_ir, vr, m1, z);
            }
            (void)emit_inst(b, IR_STORE, IR_VOID, pd, vr, ZEUS_IR_NONE);
        }
        return dst_slot;
    }

    if (is_ldouble16(ty)) {
        if (op >= BIN_EQ && op <= BIN_GE) {
            return emit_ld16_cmp(b, op, lhs, rhs);
        }
        ZeusAbiType ld_abi = make_ld16_abi(b->target);
        ZeusAbiType aabis[2] = { ld_abi, ld_abi };
        uint32_t args[2] = { lhs, rhs };
        bool is_arm = (b->target->arch == ZEUS_ARCH_ARM64 || b->target->arch == ZEUS_ARCH_RISCV64);
        const char *fn_name = NULL;
        switch (op) {
            case BIN_ADD: fn_name = is_arm ? "__addtf3" : "__zeus_f80_add"; break;
            case BIN_SUB: fn_name = is_arm ? "__subtf3" : "__zeus_f80_sub"; break;
            case BIN_MUL: fn_name = is_arm ? "__multf3" : "__zeus_f80_mul"; break;
            case BIN_DIV: fn_name = is_arm ? "__divtf3" : "__zeus_f80_div"; break;
            default: break;
        }
        if (fn_name != NULL) {
            return emit_ld16_helper_call(b, fn_name, 2u, args, aabis, IR_PTR, ld_abi);
        }
    }

    if (zeus_ir_type_is_float(ir_ty)) {
        switch (op) {
            case BIN_ADD: return emit_inst(b, IR_FADD, ir_ty, lhs, rhs, ZEUS_IR_NONE);
            case BIN_SUB: return emit_inst(b, IR_FSUB, ir_ty, lhs, rhs, ZEUS_IR_NONE);
            case BIN_MUL: return emit_inst(b, IR_FMUL, ir_ty, lhs, rhs, ZEUS_IR_NONE);
            case BIN_DIV: return emit_inst(b, IR_FDIV, ir_ty, lhs, rhs, ZEUS_IR_NONE);
            case BIN_EQ: return emit_fcmp(b, IR_CMP_EQ, lhs, rhs);
            case BIN_NE: return emit_fcmp(b, IR_CMP_NE, lhs, rhs);
            case BIN_LT: return emit_fcmp(b, IR_CMP_SLT, lhs, rhs);
            case BIN_LE: return emit_fcmp(b, IR_CMP_SLE, lhs, rhs);
            case BIN_GT: return emit_fcmp(b, IR_CMP_SGT, lhs, rhs);
            case BIN_GE: return emit_fcmp(b, IR_CMP_SGE, lhs, rhs);
            default: {
                ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
                zeus_diag_emit(b->diags, ZEUS_DIAG_ERROR, loc, "invalid floating-point binary operator");
                b->had_error = true;
                return emit_const_f(b, ir_ty, 0.0);
            }
        }
    }

    if (ir_ty == IR_PTR && (op == BIN_ADD || op == BIN_SUB)) {
        ZeusIrType ptr_int = b->target->ptr_size == 8u ? IR_I64 : IR_I32;
        uint32_t li = emit_inst(b, IR_PTRTOINT, ptr_int, lhs, ZEUS_IR_NONE, ZEUS_IR_NONE);
        uint32_t ri = rhs;
        if (b->fn->insts[ri].type != ptr_int) {
            ri = emit_inst(b, IR_SEXT, ptr_int, ri, ZEUS_IR_NONE, ZEUS_IR_NONE);
        }
        uint32_t res_i = emit_inst(b, op == BIN_ADD ? IR_ADD : IR_SUB, ptr_int, li, ri, ZEUS_IR_NONE);
        return emit_inst(b, IR_INTTOPTR, IR_PTR, res_i, ZEUS_IR_NONE, ZEUS_IR_NONE);
    }

    switch (op) {
        case BIN_ADD: {
            uint32_t res = emit_inst(b, IR_ADD, ir_ty, lhs, rhs, ZEUS_IR_NONE);
            bool safec_ovf = b->safec_mode && !b->safec_no_bounds &&
                             (b->safec_flags & ZEUS_SAFEC_OVERFLOW_TRAP) != 0u &&
                             ty->kind != TY_BOOL && ty->kind != TY_PTR &&
                             (ir_ty == IR_I32 || ir_ty == IR_I64);
            if (safec_ovf) {
                if (b->safec_in_unsafe_stmt) {
                    safec_mark_ir_unsafe_used(b);
                } else if (!b->safec_cur_ovf_proven) {
                    ZeusSourceLoc oloc = {b->cur_file != NULL ? b->cur_file : b->mod->src_filename, b->cur_line, 0u, 0u, 0u};
                    if (is_u) {
                        uint32_t ov = emit_icmp(b, IR_CMP_ULT, res, lhs);
                        emit_safec_trap_if(b, ov, "unsigned integer overflow in addition", oloc);
                    } else {
                        uint32_t x1 = emit_inst(b, IR_XOR, ir_ty, res, lhs, ZEUS_IR_NONE);
                        uint32_t x2 = emit_inst(b, IR_XOR, ir_ty, res, rhs, ZEUS_IR_NONE);
                        uint32_t both = emit_inst(b, IR_AND, ir_ty, x1, x2, ZEUS_IR_NONE);
                        uint32_t ov = emit_icmp(b, IR_CMP_SLT, both, emit_const_i(b, ir_ty, 0u));
                        emit_safec_trap_if(b, ov, "signed integer overflow in addition", oloc);
                    }
                }
            } else if ((b->ubsan_flags & ZEUS_UBSAN_SIGNED_OVF) != 0u &&
                       !is_u && ty->kind != TY_BOOL && (ir_ty == IR_I32 || ir_ty == IR_I64)) {
                uint32_t x1 = emit_inst(b, IR_XOR, ir_ty, res, lhs, ZEUS_IR_NONE);
                uint32_t x2 = emit_inst(b, IR_XOR, ir_ty, res, rhs, ZEUS_IR_NONE);
                uint32_t both = emit_inst(b, IR_AND, ir_ty, x1, x2, ZEUS_IR_NONE);
                uint32_t ov = emit_icmp(b, IR_CMP_SLT, both, emit_const_i(b, ir_ty, 0u));
                ZeusSourceLoc uloc = {b->cur_file, b->cur_line, 0u, 0u, 0u};
                emit_ubsan_trap_if(b, ov, uloc, "signed integer overflow in addition");
            }
            return res;
        }
        case BIN_SUB: {
            uint32_t res = emit_inst(b, IR_SUB, ir_ty, lhs, rhs, ZEUS_IR_NONE);
            bool safec_ovf = b->safec_mode && !b->safec_no_bounds &&
                             (b->safec_flags & ZEUS_SAFEC_OVERFLOW_TRAP) != 0u &&
                             ty->kind != TY_BOOL && ty->kind != TY_PTR &&
                             (ir_ty == IR_I32 || ir_ty == IR_I64);
            if (safec_ovf) {
                if (b->safec_in_unsafe_stmt) {
                    safec_mark_ir_unsafe_used(b);
                } else if (!b->safec_cur_ovf_proven) {
                    ZeusSourceLoc oloc = {b->cur_file != NULL ? b->cur_file : b->mod->src_filename, b->cur_line, 0u, 0u, 0u};
                    if (is_u) {
                        uint32_t ov = emit_icmp(b, IR_CMP_ULT, lhs, rhs);
                        emit_safec_trap_if(b, ov, "unsigned integer underflow in subtraction", oloc);
                    } else {
                        uint32_t x1 = emit_inst(b, IR_XOR, ir_ty, lhs, rhs, ZEUS_IR_NONE);
                        uint32_t x2 = emit_inst(b, IR_XOR, ir_ty, lhs, res, ZEUS_IR_NONE);
                        uint32_t both = emit_inst(b, IR_AND, ir_ty, x1, x2, ZEUS_IR_NONE);
                        uint32_t ov = emit_icmp(b, IR_CMP_SLT, both, emit_const_i(b, ir_ty, 0u));
                        emit_safec_trap_if(b, ov, "signed integer overflow in subtraction", oloc);
                    }
                }
            } else if ((b->ubsan_flags & ZEUS_UBSAN_SIGNED_OVF) != 0u &&
                       !is_u && ty->kind != TY_BOOL && (ir_ty == IR_I32 || ir_ty == IR_I64)) {
                uint32_t x1 = emit_inst(b, IR_XOR, ir_ty, lhs, rhs, ZEUS_IR_NONE);
                uint32_t x2 = emit_inst(b, IR_XOR, ir_ty, lhs, res, ZEUS_IR_NONE);
                uint32_t both = emit_inst(b, IR_AND, ir_ty, x1, x2, ZEUS_IR_NONE);
                uint32_t ov = emit_icmp(b, IR_CMP_SLT, both, emit_const_i(b, ir_ty, 0u));
                ZeusSourceLoc uloc = {b->cur_file, b->cur_line, 0u, 0u, 0u};
                emit_ubsan_trap_if(b, ov, uloc, "signed integer overflow in subtraction");
            }
            return res;
        }
        case BIN_MUL: {
            bool safec_ovf = b->safec_mode && !b->safec_no_bounds &&
                             (b->safec_flags & ZEUS_SAFEC_OVERFLOW_TRAP) != 0u &&
                             ty->kind != TY_BOOL && ty->kind != TY_PTR &&
                             (ir_ty == IR_I32 || ir_ty == IR_I64);
            if (safec_ovf) {
                if (b->safec_in_unsafe_stmt) {
                    safec_mark_ir_unsafe_used(b);
                } else if (!b->safec_cur_ovf_proven) {
                    ZeusSourceLoc oloc = {b->cur_file != NULL ? b->cur_file : b->mod->src_filename, b->cur_line, 0u, 0u, 0u};
                    if (is_u) {
                        if (ir_ty == IR_I32) {
                            uint32_t l64 = emit_inst(b, IR_ZEXT, IR_I64, lhs, ZEUS_IR_NONE, ZEUS_IR_NONE);
                            uint32_t r64 = emit_inst(b, IR_ZEXT, IR_I64, rhs, ZEUS_IR_NONE, ZEUS_IR_NONE);
                            uint32_t p64 = emit_inst(b, IR_MUL, IR_I64, l64, r64, ZEUS_IR_NONE);
                            uint32_t hi32 = emit_inst(b, IR_LSHR, IR_I64, p64, emit_const_i(b, IR_I64, 32u), ZEUS_IR_NONE);
                            uint32_t ov = emit_icmp(b, IR_CMP_NE, hi32, emit_const_i(b, IR_I64, 0u));
                            emit_safec_trap_if(b, ov, "unsigned integer overflow in multiplication", oloc);
                            return emit_inst(b, IR_TRUNC, IR_I32, p64, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        }
                        uint32_t lo = emit_inst(b, IR_MUL, IR_I64, lhs, rhs, ZEUS_IR_NONE);
                        uint32_t hi = emit_inst(b, IR_UMULH, IR_I64, lhs, rhs, ZEUS_IR_NONE);
                        uint32_t ov = emit_icmp(b, IR_CMP_NE, hi, emit_const_i(b, IR_I64, 0u));
                        emit_safec_trap_if(b, ov, "unsigned integer overflow in multiplication", oloc);
                        return lo;
                    }
                    if (ir_ty == IR_I32) {
                        uint32_t l64 = emit_inst(b, IR_SEXT, IR_I64, lhs, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t r64 = emit_inst(b, IR_SEXT, IR_I64, rhs, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t p64 = emit_inst(b, IR_MUL, IR_I64, l64, r64, ZEUS_IR_NONE);
                        uint32_t p32 = emit_inst(b, IR_TRUNC, IR_I32, p64, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t p32_ext = emit_inst(b, IR_SEXT, IR_I64, p32, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t ov = emit_icmp(b, IR_CMP_NE, p64, p32_ext);
                        emit_safec_trap_if(b, ov, "signed integer overflow in multiplication", oloc);
                        return p32;
                    }
                    uint32_t lo = emit_inst(b, IR_MUL, IR_I64, lhs, rhs, ZEUS_IR_NONE);
                    uint32_t hi = emit_inst(b, IR_SMULH, IR_I64, lhs, rhs, ZEUS_IR_NONE);
                    uint32_t sign = emit_inst(b, IR_ASHR, IR_I64, lo, emit_const_i(b, IR_I64, 63u), ZEUS_IR_NONE);
                    uint32_t ov = emit_icmp(b, IR_CMP_NE, hi, sign);
                    emit_safec_trap_if(b, ov, "signed integer overflow in multiplication", oloc);
                    return lo;
                }
            } else if ((b->ubsan_flags & ZEUS_UBSAN_SIGNED_OVF) != 0u &&
                       !is_u && ty->kind != TY_BOOL && (ir_ty == IR_I32 || ir_ty == IR_I64)) {
                ZeusSourceLoc uloc = {b->cur_file, b->cur_line, 0u, 0u, 0u};
                if (ir_ty == IR_I32) {
                    uint32_t l64 = emit_inst(b, IR_SEXT, IR_I64, lhs, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    uint32_t r64 = emit_inst(b, IR_SEXT, IR_I64, rhs, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    uint32_t p64 = emit_inst(b, IR_MUL, IR_I64, l64, r64, ZEUS_IR_NONE);
                    uint32_t p32 = emit_inst(b, IR_TRUNC, IR_I32, p64, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    uint32_t p32_ext = emit_inst(b, IR_SEXT, IR_I64, p32, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    uint32_t ov = emit_icmp(b, IR_CMP_NE, p64, p32_ext);
                    emit_ubsan_trap_if(b, ov, uloc, "signed integer overflow in multiplication");
                    return p32;
                }
                uint32_t lo = emit_inst(b, IR_MUL, IR_I64, lhs, rhs, ZEUS_IR_NONE);
                uint32_t hi = emit_inst(b, IR_SMULH, IR_I64, lhs, rhs, ZEUS_IR_NONE);
                uint32_t sign = emit_inst(b, IR_ASHR, IR_I64, lo, emit_const_i(b, IR_I64, 63u), ZEUS_IR_NONE);
                uint32_t ov = emit_icmp(b, IR_CMP_NE, hi, sign);
                emit_ubsan_trap_if(b, ov, uloc, "signed integer overflow in multiplication");
                return lo;
            }
            return emit_inst(b, IR_MUL, ir_ty, lhs, rhs, ZEUS_IR_NONE);
        }
        case BIN_DIV:
        case BIN_MOD: {
            if (b->safec_mode && !b->safec_no_bounds) {
                if (b->safec_in_unsafe_stmt) {
                    safec_mark_ir_unsafe_used(b);
                } else {
                    ZeusSourceLoc dloc = {b->cur_file != NULL ? b->cur_file : b->mod->src_filename, b->cur_line, 0u, 0u, 0u};
                    uint32_t z = emit_const_i(b, ir_ty, 0u);
                    uint32_t is_z = emit_icmp(b, IR_CMP_EQ, rhs, z);
                    emit_safec_trap_if(b, is_z, "division by zero", dloc);
                    if (!is_u) {
                        uint32_t bits = zeus_ir_type_bits(ir_ty, b->target);
                        uint64_t min_u = UINT64_C(1) << (bits - 1u);
                        uint64_t m1_u = (bits >= 64u) ? UINT64_MAX : ((UINT64_C(1) << bits) - 1u);
                        uint32_t is_min = emit_icmp(b, IR_CMP_EQ, lhs, emit_const_i(b, ir_ty, min_u));
                        uint32_t is_m1 = emit_icmp(b, IR_CMP_EQ, rhs, emit_const_i(b, ir_ty, m1_u));
                        uint32_t ov = emit_inst(b, IR_AND, IR_I32, is_min, is_m1, ZEUS_IR_NONE);
                        emit_safec_trap_if(b, ov, "signed division overflow", dloc);
                    }
                }
            }
            if ((b->ubsan_flags & ZEUS_UBSAN_DIV_ZERO) != 0u) {
                ZeusSourceLoc uloc = {b->cur_file, b->cur_line, 0u, 0u, 0u};
                uint32_t is_z = emit_icmp(b, IR_CMP_EQ, rhs, emit_const_i(b, ir_ty, 0u));
                emit_ubsan_trap_if(b, is_z, uloc, "division by zero");
                if (!is_u && ty->kind != TY_BOOL) {
                    uint32_t bits = zeus_ir_type_bits(ir_ty, b->target);
                    uint64_t min_u = UINT64_C(1) << (bits - 1u);
                    uint64_t m1_u = (bits >= 64u) ? UINT64_MAX : ((UINT64_C(1) << bits) - 1u);
                    uint32_t is_min = emit_icmp(b, IR_CMP_EQ, lhs, emit_const_i(b, ir_ty, min_u));
                    uint32_t is_m1 = emit_icmp(b, IR_CMP_EQ, rhs, emit_const_i(b, ir_ty, m1_u));
                    uint32_t ov = emit_inst(b, IR_AND, IR_I32, is_min, is_m1, ZEUS_IR_NONE);
                    emit_ubsan_trap_if(b, ov, uloc, "signed integer overflow in division");
                }
            }
            if (op == BIN_DIV) {
                return emit_inst(b, is_u ? IR_UDIV : IR_SDIV, ir_ty, lhs, rhs, ZEUS_IR_NONE);
            }
            return emit_inst(b, is_u ? IR_UREM : IR_SREM, ir_ty, lhs, rhs, ZEUS_IR_NONE);
        }
        case BIN_BITAND: return emit_inst(b, IR_AND, ir_ty, lhs, rhs, ZEUS_IR_NONE);
        case BIN_BITOR: return emit_inst(b, IR_OR, ir_ty, lhs, rhs, ZEUS_IR_NONE);
        case BIN_BITXOR: return emit_inst(b, IR_XOR, ir_ty, lhs, rhs, ZEUS_IR_NONE);
        case BIN_SHL:
        case BIN_SHR: {
            if (b->safec_mode && !b->safec_no_bounds) {
                if (b->safec_in_unsafe_stmt) {
                    safec_mark_ir_unsafe_used(b);
                } else {
                    ZeusSourceLoc sloc = {b->cur_file != NULL ? b->cur_file : b->mod->src_filename, b->cur_line, 0u, 0u, 0u};
                    uint32_t lbits = zeus_ir_type_bits(ir_ty, b->target);
                    ZeusIrType r_ty = b->fn->insts[rhs].type;
                    uint32_t bad_sh = emit_icmp(b, IR_CMP_UGE, rhs, emit_const_i(b, r_ty, lbits));
                    emit_safec_trap_if(b, bad_sh, "shift amount out of range", sloc);
                }
            }
            if ((b->ubsan_flags & ZEUS_UBSAN_SHIFT) != 0u) {
                ZeusSourceLoc uloc = {b->cur_file, b->cur_line, 0u, 0u, 0u};
                uint32_t lbits = zeus_ir_type_bits(ir_ty, b->target);
                ZeusIrType r_ty = b->fn->insts[rhs].type;
                uint32_t bad_sh = emit_icmp(b, IR_CMP_UGE, rhs, emit_const_i(b, r_ty, lbits));
                emit_ubsan_trap_if(b, bad_sh, uloc, "shift exponent out of range");
                if (op == BIN_SHL && !is_u && ty->kind != TY_BOOL &&
                    (ir_ty == IR_I32 || ir_ty == IR_I64)) {
                    uint32_t neg_lhs = emit_icmp(b, IR_CMP_SLT, lhs, emit_const_i(b, ir_ty, 0u));
                    emit_ubsan_trap_if(b, neg_lhs, uloc, "left shift of negative value");
                }
            }
            uint32_t r = rhs;
            if (b->fn->insts[r].type != ir_ty) {
                uint32_t rbits = zeus_ir_type_bits(b->fn->insts[r].type, b->target);
                uint32_t lbits = zeus_ir_type_bits(ir_ty, b->target);
                r = emit_inst(b, rbits > lbits ? IR_TRUNC : IR_ZEXT, ir_ty, r,
                              ZEUS_IR_NONE, ZEUS_IR_NONE);
            }
            ZeusIrOp sop = (op == BIN_SHL) ? IR_SHL : (is_u ? IR_LSHR : IR_ASHR);
            uint32_t res = emit_inst(b, sop, ir_ty, lhs, r, ZEUS_IR_NONE);
            if ((b->ubsan_flags & ZEUS_UBSAN_SHIFT) != 0u && op == BIN_SHL &&
                !is_u && ty->kind != TY_BOOL && (ir_ty == IR_I32 || ir_ty == IR_I64)) {
                ZeusSourceLoc uloc = {b->cur_file, b->cur_line, 0u, 0u, 0u};
                uint32_t res_neg = emit_icmp(b, IR_CMP_SLT, res, emit_const_i(b, ir_ty, 0u));
                uint32_t back = emit_inst(b, IR_ASHR, ir_ty, res, r, ZEUS_IR_NONE);
                uint32_t mismatch = emit_icmp(b, IR_CMP_NE, back, lhs);
                uint32_t ov = emit_inst(b, IR_OR, IR_I32, res_neg, mismatch, ZEUS_IR_NONE);
                emit_ubsan_trap_if(b, ov, uloc, "left shift overflow");
            }
            return res;
        }
        case BIN_EQ: return emit_icmp(b, IR_CMP_EQ, lhs, rhs);
        case BIN_NE: return emit_icmp(b, IR_CMP_NE, lhs, rhs);
        case BIN_LT: return emit_icmp(b, is_u ? IR_CMP_ULT : IR_CMP_SLT, lhs, rhs);
        case BIN_LE: return emit_icmp(b, is_u ? IR_CMP_ULE : IR_CMP_SLE, lhs, rhs);
        case BIN_GT: return emit_icmp(b, is_u ? IR_CMP_UGT : IR_CMP_SGT, lhs, rhs);
        case BIN_GE: return emit_icmp(b, is_u ? IR_CMP_UGE : IR_CMP_SGE, lhs, rhs);
        default: {
            ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
            zeus_diag_emit(b->diags, ZEUS_DIAG_ERROR, loc, "invalid binary operator");
            b->had_error = true;
            return emit_const_i(b, ir_ty, 0u);
        }
    }
}

static ZeusIrType atomic_int_type_for_size(uint64_t sz) {
    switch (sz) {
        case 1u: return IR_I8;
        case 2u: return IR_I16;
        case 4u: return IR_I32;
        case 8u: return IR_I64;
        default: return IR_VOID;
    }
}

static ZeusIrMemOrder eval_mem_order(IrBuilder *b, const ZeusExpr *e, ZeusIrMemOrder def_order) {
    if (e == NULL) {
        return def_order;
    }
    int64_t v = 0;
    if (zeus_eval_const_int(e, NULL, &v) && v >= 0 && v <= (int64_t)IR_MO_SEQ_CST) {
        return (ZeusIrMemOrder)v;
    }
    (void)lower_expr(b, e);
    return IR_MO_SEQ_CST;
}

static uint32_t emit_bitcast_to_int(IrBuilder *b, uint32_t val, ZeusIrType src_ty, ZeusIrType int_ty) {
    if (src_ty == int_ty) {
        return val;
    }
    if (src_ty == IR_PTR) {
        return emit_inst(b, IR_PTRTOINT, int_ty, val, ZEUS_IR_NONE, ZEUS_IR_NONE);
    }
    uint64_t sz = (src_ty == IR_F32) ? 4u : 8u;
    uint32_t tmp = emit_alloca_entry(b, sz, (uint32_t)sz);
    (void)emit_inst(b, IR_STORE, IR_VOID, tmp, val, ZEUS_IR_NONE);
    return emit_inst(b, IR_LOAD, int_ty, tmp, ZEUS_IR_NONE, ZEUS_IR_NONE);
}

static uint32_t emit_bitcast_from_int(IrBuilder *b, uint32_t val, ZeusIrType dst_ty) {
    if (b->fn->insts[val].type == dst_ty) {
        return val;
    }
    if (dst_ty == IR_PTR) {
        return emit_inst(b, IR_INTTOPTR, IR_PTR, val, ZEUS_IR_NONE, ZEUS_IR_NONE);
    }
    uint64_t sz = (dst_ty == IR_F32) ? 4u : 8u;
    uint32_t tmp = emit_alloca_entry(b, sz, (uint32_t)sz);
    (void)emit_inst(b, IR_STORE, IR_VOID, tmp, val, ZEUS_IR_NONE);
    return emit_inst(b, IR_LOAD, dst_ty, tmp, ZEUS_IR_NONE, ZEUS_IR_NONE);
}

static bool atomic_is_lock_free_16(const IrBuilder *b, const ZeusType *c_ty) {
    return c_ty != NULL && c_ty->size == 16u && c_ty->align >= 16u &&
           (b->target->arch == ZEUS_ARCH_ARM64 || b->target->arch == ZEUS_ARCH_X86_64);
}

static uint32_t emit_atomic_lock_ptr(IrBuilder *b, uint32_t obj_addr) {
    ZeusStr sym = zeus_intern_n(b->interner, "__zeus_atomic_locks", 19u);
    if (!b->emitted_atomic_locks) {
        b->emitted_atomic_locks = true;
        ZeusIrData *gd = ZEUS_ARENA_NEW(b->arena, ZeusIrData);
        gd->name = sym;
        gd->bytes = NULL; /* zero-initialized .bss */
        gd->len = 64u * 4u; /* 64 striped 32-bit spinlocks */
        gd->align = 64u;
        bool use_static = (b->target->obj_format == ZEUS_OBJ_WASM);
        gd->is_static = use_static;
        gd->is_defined = true;
        gd->is_rodata = false;
        gd->is_weak = !use_static;
        if (b->mod->globals_tail == NULL) {
            b->mod->globals = gd;
            b->mod->globals_tail = gd;
        } else {
            b->mod->globals_tail->next = gd;
            b->mod->globals_tail = gd;
        }
        b->mod->global_count++;
    }
    ZeusIrType ptr_int = (b->target->ptr_size == 4u) ? IR_I32 : IR_I64;
    uint32_t ai = emit_inst(b, IR_PTRTOINT, ptr_int, obj_addr, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t sh = emit_inst(b, IR_LSHR, ptr_int, ai, emit_const_i(b, ptr_int, 4u), ZEUS_IR_NONE);
    uint32_t idx = emit_inst(b, IR_AND, ptr_int, sh, emit_const_i(b, ptr_int, 63u), ZEUS_IR_NONE);
    uint32_t byte_off = emit_inst(b, IR_SHL, ptr_int, idx, emit_const_i(b, ptr_int, 2u), ZEUS_IR_NONE);
    ZeusIrInst *ga = ir_alloc_inst(b->fn, IR_GLOBAL_ADDR, IR_PTR);
    ga->sym = sym;
    uint32_t base_id = ga->id;
    ir_append_inst_b(b, base_id);
    uint32_t base_i = emit_inst(b, IR_PTRTOINT, ptr_int, base_id, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t lp_i = emit_inst(b, IR_ADD, ptr_int, base_i, byte_off, ZEUS_IR_NONE);
    return emit_inst(b, IR_INTTOPTR, IR_PTR, lp_i, ZEUS_IR_NONE, ZEUS_IR_NONE);
}

static uint32_t emit_atomic_lock_acquire(IrBuilder *b, uint32_t obj_addr) {
    uint32_t lp = emit_atomic_lock_ptr(b, obj_addr);
    uint32_t spin_bb = ir_new_block(b->fn);
    uint32_t wait_bb = ir_new_block(b->fn);
    uint32_t crit_bb = ir_new_block(b->fn);
    (void)emit_inst(b, IR_JMP, IR_VOID, spin_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);
    b->cur_bb = spin_bb;
    uint32_t one = emit_const_i(b, IR_I32, 1u);
    uint32_t old = emit_inst(b, IR_ATOMIC_RMW, IR_I32, lp, one, ZEUS_IR_NONE);
    b->fn->insts[old].cmp = (uint8_t)IR_RMW_XCHG;
    b->fn->insts[old].imm_u64 = (uint64_t)IR_MO_ACQUIRE;
    uint32_t busy = emit_icmp(b, IR_CMP_NE, old, emit_const_i(b, IR_I32, 0u));
    (void)emit_inst(b, IR_BR, IR_VOID, busy, wait_bb, crit_bb);
    b->cur_bb = wait_bb;
    uint32_t yh = emit_inst(b, IR_FENCE, IR_VOID, ZEUS_IR_NONE, ZEUS_IR_NONE, ZEUS_IR_NONE);
    b->fn->insts[yh].cmp = (uint8_t)IR_MO_RELAXED;
    b->fn->insts[yh].imm_u64 = 2u; /* CPU yield/pause hint */
    (void)emit_inst(b, IR_JMP, IR_VOID, spin_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);
    b->cur_bb = crit_bb;
    return lp;
}

static void emit_atomic_lock_release(IrBuilder *b, uint32_t lp) {
    uint32_t st = emit_inst(b, IR_ATOMIC_STORE, IR_VOID, lp,
                            emit_const_i(b, IR_I32, 0u), ZEUS_IR_NONE);
    b->fn->insts[st].cmp = (uint8_t)IR_MO_RELEASE;
}

static uint32_t emit_atomic_load_c(IrBuilder *b, ZeusSourceLoc loc, uint32_t addr,
                                   const ZeusType *c_ty, ZeusIrMemOrder order) {
    (void)loc;
    if (is_mem_value(c_ty)) {
        ZeusIrType ity = atomic_int_type_for_size(c_ty->size);
        if (ity != IR_VOID) {
            uint32_t ld = emit_inst(b, IR_ATOMIC_LOAD, ity, addr, ZEUS_IR_NONE, ZEUS_IR_NONE);
            b->fn->insts[ld].cmp = (uint8_t)order;
            uint32_t tmp = emit_alloca_entry(b, c_ty->size, c_ty->align);
            (void)emit_inst(b, IR_STORE, IR_VOID, tmp, ld, ZEUS_IR_NONE);
            return tmp;
        }
        uint32_t tmp = emit_alloca_entry(b, c_ty->size, c_ty->align);
        if (atomic_is_lock_free_16(b, c_ty)) {
            uint32_t ld = emit_inst(b, IR_ATOMIC_LOAD16, IR_VOID, tmp, addr, ZEUS_IR_NONE);
            b->fn->insts[ld].cmp = (uint8_t)order;
            return tmp;
        }
        uint32_t lp = emit_atomic_lock_acquire(b, addr);
        emit_copy_mem(b, tmp, addr, c_ty->size);
        emit_atomic_lock_release(b, lp);
        return tmp;
    }
    ZeusIrType ir_ty = ast_type_to_ir(c_ty);
    if (zeus_ir_type_is_float(ir_ty)) {
        ZeusIrType ity = (ir_ty == IR_F32) ? IR_I32 : IR_I64;
        uint32_t ld = emit_inst(b, IR_ATOMIC_LOAD, ity, addr, ZEUS_IR_NONE, ZEUS_IR_NONE);
        b->fn->insts[ld].cmp = (uint8_t)order;
        return emit_bitcast_from_int(b, ld, ir_ty);
    }
    uint32_t ld = emit_inst(b, IR_ATOMIC_LOAD, ir_ty, addr, ZEUS_IR_NONE, ZEUS_IR_NONE);
    b->fn->insts[ld].cmp = (uint8_t)order;
    return ld;
}

static void emit_atomic_store_c(IrBuilder *b, ZeusSourceLoc loc, uint32_t addr,
                                uint32_t val, const ZeusType *c_ty, ZeusIrMemOrder order) {
    (void)loc;
    if (is_mem_value(c_ty)) {
        ZeusIrType ity = atomic_int_type_for_size(c_ty->size);
        if (ity != IR_VOID) {
            uint32_t bits = emit_inst(b, IR_LOAD, ity, val, ZEUS_IR_NONE, ZEUS_IR_NONE);
            uint32_t st = emit_inst(b, IR_ATOMIC_STORE, IR_VOID, addr, bits, ZEUS_IR_NONE);
            b->fn->insts[st].cmp = (uint8_t)order;
            return;
        }
        if (atomic_is_lock_free_16(b, c_ty)) {
            uint32_t st = emit_inst(b, IR_ATOMIC_STORE16, IR_VOID, addr, val, ZEUS_IR_NONE);
            b->fn->insts[st].cmp = (uint8_t)order;
            return;
        }
        uint32_t lp = emit_atomic_lock_acquire(b, addr);
        emit_copy_mem(b, addr, val, c_ty->size);
        emit_atomic_lock_release(b, lp);
        return;
    }
    ZeusIrType ir_ty = ast_type_to_ir(c_ty);
    uint32_t store_v = val;
    if (zeus_ir_type_is_float(ir_ty)) {
        ZeusIrType ity = (ir_ty == IR_F32) ? IR_I32 : IR_I64;
        store_v = emit_bitcast_to_int(b, val, ir_ty, ity);
    }
    uint32_t st = emit_inst(b, IR_ATOMIC_STORE, IR_VOID, addr, store_v, ZEUS_IR_NONE);
    b->fn->insts[st].cmp = (uint8_t)order;
}

static uint32_t emit_atomic_xchg_c(IrBuilder *b, ZeusSourceLoc loc, uint32_t addr,
                                   uint32_t val, const ZeusType *c_ty, ZeusIrMemOrder order) {
    (void)loc;
    if (is_mem_value(c_ty)) {
        ZeusIrType ity = atomic_int_type_for_size(c_ty->size);
        if (ity != IR_VOID) {
            uint32_t bits = emit_inst(b, IR_LOAD, ity, val, ZEUS_IR_NONE, ZEUS_IR_NONE);
            uint32_t old = emit_inst(b, IR_ATOMIC_RMW, ity, addr, bits, ZEUS_IR_NONE);
            b->fn->insts[old].cmp = (uint8_t)IR_RMW_XCHG;
            b->fn->insts[old].imm_u64 = (uint64_t)order;
            uint32_t tmp = emit_alloca_entry(b, c_ty->size, c_ty->align);
            (void)emit_inst(b, IR_STORE, IR_VOID, tmp, old, ZEUS_IR_NONE);
            return tmp;
        }
        uint32_t old_slot = emit_alloca_entry(b, c_ty->size, c_ty->align);
        if (atomic_is_lock_free_16(b, c_ty)) {
            uint32_t ld = emit_inst(b, IR_ATOMIC_LOAD16, IR_VOID, old_slot, addr, ZEUS_IR_NONE);
            b->fn->insts[ld].cmp = (uint8_t)IR_MO_RELAXED;
            uint32_t loop_bb = ir_new_block(b->fn);
            uint32_t done_bb = ir_new_block(b->fn);
            (void)emit_inst(b, IR_JMP, IR_VOID, loop_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);
            b->cur_bb = loop_bb;
            uint32_t ok = emit_inst(b, IR_ATOMIC_CAS16, IR_I8, addr, old_slot, val);
            b->fn->insts[ok].cmp = (uint8_t)order;
            uint32_t cond = emit_icmp(b, IR_CMP_NE, ok, emit_const_i(b, IR_I8, 0u));
            (void)emit_inst(b, IR_BR, IR_VOID, cond, done_bb, loop_bb);
            b->cur_bb = done_bb;
            return old_slot;
        }
        uint32_t lp = emit_atomic_lock_acquire(b, addr);
        emit_copy_mem(b, old_slot, addr, c_ty->size);
        emit_copy_mem(b, addr, val, c_ty->size);
        emit_atomic_lock_release(b, lp);
        return old_slot;
    }
    ZeusIrType ir_ty = ast_type_to_ir(c_ty);
    if (zeus_ir_type_is_float(ir_ty)) {
        ZeusIrType ity = (ir_ty == IR_F32) ? IR_I32 : IR_I64;
        uint32_t bits = emit_bitcast_to_int(b, val, ir_ty, ity);
        uint32_t old = emit_inst(b, IR_ATOMIC_RMW, ity, addr, bits, ZEUS_IR_NONE);
        b->fn->insts[old].cmp = (uint8_t)IR_RMW_XCHG;
        b->fn->insts[old].imm_u64 = (uint64_t)order;
        return emit_bitcast_from_int(b, old, ir_ty);
    }
    uint32_t old = emit_inst(b, IR_ATOMIC_RMW, ir_ty, addr, val, ZEUS_IR_NONE);
    b->fn->insts[old].cmp = (uint8_t)IR_RMW_XCHG;
    b->fn->insts[old].imm_u64 = (uint64_t)order;
    return old;
}

static uint32_t emit_atomic_cas_c(IrBuilder *b, ZeusSourceLoc loc, uint32_t addr,
                                  uint32_t exp_ptr, uint32_t desired,
                                  const ZeusType *c_ty, ZeusIrMemOrder order) {
    (void)loc;
    ZeusIrType cas_ty = ast_type_to_ir(c_ty);
    uint32_t exp_bits = ZEUS_IR_NONE;
    uint32_t des_bits = desired;
    if (is_mem_value(c_ty)) {
        cas_ty = atomic_int_type_for_size(c_ty->size);
        if (cas_ty == IR_VOID) {
            if (atomic_is_lock_free_16(b, c_ty)) {
                uint32_t ok = emit_inst(b, IR_ATOMIC_CAS16, IR_I8, addr, exp_ptr, desired);
                b->fn->insts[ok].cmp = (uint8_t)order;
                return ok;
            }
            /* Arbitrary >8B aggregate CAS via striped spinlock */
            uint32_t lp = emit_atomic_lock_acquire(b, addr);
            ZeusIrType ptr_int = (b->target->ptr_size == 4u) ? IR_I32 : IR_I64;
            uint32_t idx_slot = emit_alloca_entry(b, b->target->ptr_size, (uint32_t)b->target->ptr_size);
            uint32_t res_slot = emit_alloca_entry(b, 1u, 1u);
            (void)emit_inst(b, IR_STORE, IR_VOID, idx_slot, emit_const_i(b, ptr_int, 0u), ZEUS_IR_NONE);
            uint32_t cmp_bb = ir_new_block(b->fn);
            uint32_t step_bb = ir_new_block(b->fn);
            uint32_t eq_bb = ir_new_block(b->fn);
            uint32_t ne_bb = ir_new_block(b->fn);
            uint32_t done_bb = ir_new_block(b->fn);
            (void)emit_inst(b, IR_JMP, IR_VOID, cmp_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);

            b->cur_bb = cmp_bb;
            uint32_t idx = emit_inst(b, IR_LOAD, ptr_int, idx_slot, ZEUS_IR_NONE, ZEUS_IR_NONE);
            uint32_t more = emit_icmp(b, IR_CMP_ULT, idx, emit_const_i(b, ptr_int, c_ty->size));
            (void)emit_inst(b, IR_BR, IR_VOID, more, step_bb, eq_bb);

            b->cur_bb = step_bb;
            uint32_t a_i = emit_inst(b, IR_PTRTOINT, ptr_int, addr, ZEUS_IR_NONE, ZEUS_IR_NONE);
            uint32_t e_i = emit_inst(b, IR_PTRTOINT, ptr_int, exp_ptr, ZEUS_IR_NONE, ZEUS_IR_NONE);
            uint32_t pa = emit_inst(b, IR_INTTOPTR, IR_PTR,
                                    emit_inst(b, IR_ADD, ptr_int, a_i, idx, ZEUS_IR_NONE),
                                    ZEUS_IR_NONE, ZEUS_IR_NONE);
            uint32_t pe = emit_inst(b, IR_INTTOPTR, IR_PTR,
                                    emit_inst(b, IR_ADD, ptr_int, e_i, idx, ZEUS_IR_NONE),
                                    ZEUS_IR_NONE, ZEUS_IR_NONE);
            uint32_t ba = emit_inst(b, IR_LOAD, IR_I8, pa, ZEUS_IR_NONE, ZEUS_IR_NONE);
            uint32_t be = emit_inst(b, IR_LOAD, IR_I8, pe, ZEUS_IR_NONE, ZEUS_IR_NONE);
            uint32_t next_idx = emit_inst(b, IR_ADD, ptr_int, idx, emit_const_i(b, ptr_int, 1u), ZEUS_IR_NONE);
            (void)emit_inst(b, IR_STORE, IR_VOID, idx_slot, next_idx, ZEUS_IR_NONE);
            uint32_t same = emit_icmp(b, IR_CMP_EQ, ba, be);
            (void)emit_inst(b, IR_BR, IR_VOID, same, cmp_bb, ne_bb);

            b->cur_bb = eq_bb;
            emit_copy_mem(b, addr, desired, c_ty->size);
            (void)emit_inst(b, IR_STORE, IR_VOID, res_slot, emit_const_i(b, IR_I8, 1u), ZEUS_IR_NONE);
            (void)emit_inst(b, IR_JMP, IR_VOID, done_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);

            b->cur_bb = ne_bb;
            emit_copy_mem(b, exp_ptr, addr, c_ty->size);
            (void)emit_inst(b, IR_STORE, IR_VOID, res_slot, emit_const_i(b, IR_I8, 0u), ZEUS_IR_NONE);
            (void)emit_inst(b, IR_JMP, IR_VOID, done_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);

            b->cur_bb = done_bb;
            emit_atomic_lock_release(b, lp);
            return emit_inst(b, IR_LOAD, IR_I8, res_slot, ZEUS_IR_NONE, ZEUS_IR_NONE);
        }
        exp_bits = emit_inst(b, IR_LOAD, cas_ty, exp_ptr, ZEUS_IR_NONE, ZEUS_IR_NONE);
        des_bits = emit_inst(b, IR_LOAD, cas_ty, desired, ZEUS_IR_NONE, ZEUS_IR_NONE);
    } else if (zeus_ir_type_is_float(cas_ty)) {
        ZeusIrType ity = (cas_ty == IR_F32) ? IR_I32 : IR_I64;
        exp_bits = emit_inst(b, IR_LOAD, ity, exp_ptr, ZEUS_IR_NONE, ZEUS_IR_NONE);
        des_bits = emit_bitcast_to_int(b, desired, cas_ty, ity);
        cas_ty = ity;
    } else {
        exp_bits = emit_inst(b, IR_LOAD, cas_ty, exp_ptr, ZEUS_IR_NONE, ZEUS_IR_NONE);
    }
    uint32_t old = emit_inst(b, IR_CAS, cas_ty, addr, exp_bits, des_bits);
    b->fn->insts[old].cmp = (uint8_t)order;
    uint32_t eq = emit_icmp(b, IR_CMP_EQ, old, exp_bits);
    uint32_t fail_bb = ir_new_block(b->fn);
    uint32_t done_bb = ir_new_block(b->fn);
    (void)emit_inst(b, IR_BR, IR_VOID, eq, done_bb, fail_bb);
    b->cur_bb = fail_bb;
    (void)emit_inst(b, IR_STORE, IR_VOID, exp_ptr, old, ZEUS_IR_NONE);
    (void)emit_inst(b, IR_JMP, IR_VOID, done_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);
    b->cur_bb = done_bb;
    return emit_inst(b, IR_TRUNC, IR_I8, eq, ZEUS_IR_NONE, ZEUS_IR_NONE);
}

static uint32_t emit_atomic_compound_cas_loop(IrBuilder *b, uint32_t addr,
                                              const ZeusType *lty, ZeusBinOp op,
                                              uint32_t rhs_v, const ZeusType *rty,
                                              bool return_old, ZeusIrMemOrder order) {
    ZeusIrType ir_ty = ast_type_to_ir(lty);
    ZeusIrType cas_ty = zeus_ir_type_is_float(ir_ty)
                           ? (ir_ty == IR_F32 ? IR_I32 : IR_I64)
                           : ir_ty;
    uint64_t cas_sz = (cas_ty == IR_I8) ? 1u : ((cas_ty == IR_I16) ? 2u :
                      ((cas_ty == IR_I32 || (cas_ty == IR_PTR && b->target->ptr_size == 4u)) ? 4u : 8u));
    uint32_t old_slot = emit_alloca_entry(b, cas_sz, (uint32_t)cas_sz);
    uint32_t init_bits = emit_inst(b, IR_ATOMIC_LOAD, cas_ty, addr, ZEUS_IR_NONE, ZEUS_IR_NONE);
    b->fn->insts[init_bits].cmp = (uint8_t)IR_MO_RELAXED;
    (void)emit_inst(b, IR_STORE, IR_VOID, old_slot, init_bits, ZEUS_IR_NONE);

    uint32_t loop_bb = ir_new_block(b->fn);
    uint32_t retry_bb = ir_new_block(b->fn);
    uint32_t done_bb = ir_new_block(b->fn);
    (void)emit_inst(b, IR_JMP, IR_VOID, loop_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);

    b->cur_bb = loop_bb;
    uint32_t cur_bits = emit_inst(b, IR_LOAD, cas_ty, old_slot, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t old_v = zeus_ir_type_is_float(ir_ty) ? emit_bitcast_from_int(b, cur_bits, ir_ty) : cur_bits;

    static const ZeusType k_ty_i32 = {
        .kind = TY_INT,
        .size = 4u,
        .align = 4u,
        .is_unsigned = false,
        .is_complete = true
    };
    const ZeusType *plty = (zeus_type_is_integer(lty) && lty->size < 4u) ? &k_ty_i32 : lty;
    const ZeusType *prty = (zeus_type_is_integer(rty) && rty->size < 4u) ? &k_ty_i32 : rty;
    uint32_t new_v = ZEUS_IR_NONE;
    if (op == BIN_SHL || op == BIN_SHR) {
        uint32_t old_c = emit_convert(b, old_v, lty, plty);
        uint32_t rhs_c = emit_convert(b, rhs_v, rty, prty);
        uint32_t res_c = lower_binop_value(b, op, plty, old_c, rhs_c);
        new_v = emit_convert(b, res_c, plty, lty);
    } else {
        const ZeusType *op_ty = plty;
        if (prty->kind == TY_LDOUBLE || plty->kind == TY_LDOUBLE) {
            op_ty = prty->kind == TY_LDOUBLE ? prty : plty;
        } else if (prty->kind == TY_DOUBLE || plty->kind == TY_DOUBLE) {
            op_ty = prty->kind == TY_DOUBLE ? prty : plty;
        } else if (prty->kind == TY_FLOAT || plty->kind == TY_FLOAT) {
            op_ty = prty->kind == TY_FLOAT ? prty : plty;
        } else if (prty->kind == TY_F16 || plty->kind == TY_F16) {
            static const ZeusType k_ty_f32_a = {
                .kind = TY_FLOAT, .size = 4u, .align = 4u, .is_complete = true
            };
            op_ty = &k_ty_f32_a;
        } else if (prty->size > plty->size ||
                   (prty->size == plty->size && prty->is_unsigned && !plty->is_unsigned)) {
            op_ty = prty;
        }
        uint32_t old_c = emit_convert(b, old_v, lty, op_ty);
        uint32_t rhs_c = emit_convert(b, rhs_v, rty, op_ty);
        uint32_t res_c = lower_binop_value(b, op, op_ty, old_c, rhs_c);
        new_v = emit_convert(b, res_c, op_ty, lty);
    }
    uint32_t new_bits = zeus_ir_type_is_float(ir_ty) ? emit_bitcast_to_int(b, new_v, ir_ty, cas_ty) : new_v;
    uint32_t actual = emit_inst(b, IR_CAS, cas_ty, addr, cur_bits, new_bits);
    b->fn->insts[actual].cmp = (uint8_t)order;
    uint32_t eq = emit_icmp(b, IR_CMP_EQ, actual, cur_bits);
    (void)emit_inst(b, IR_BR, IR_VOID, eq, done_bb, retry_bb);

    b->cur_bb = retry_bb;
    (void)emit_inst(b, IR_STORE, IR_VOID, old_slot, actual, ZEUS_IR_NONE);
    (void)emit_inst(b, IR_JMP, IR_VOID, loop_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);

    b->cur_bb = done_bb;
    return return_old ? old_v : new_v;
}

static uint32_t emit_atomic_nand_cas_loop(IrBuilder *b, uint32_t addr, uint32_t rhs_v,
                                          const ZeusType *elem_ty, ZeusIrMemOrder order,
                                          bool return_new) {
    ZeusIrType ir_ty = ast_type_to_ir(elem_ty);
    uint64_t sz = (ir_ty == IR_I8) ? 1u : ((ir_ty == IR_I16) ? 2u :
                  ((ir_ty == IR_I32 || (ir_ty == IR_PTR && b->target->ptr_size == 4u)) ? 4u : 8u));
    uint32_t old_slot = emit_alloca_entry(b, sz, (uint32_t)sz);
    uint32_t init_v = emit_inst(b, IR_ATOMIC_LOAD, ir_ty, addr, ZEUS_IR_NONE, ZEUS_IR_NONE);
    b->fn->insts[init_v].cmp = (uint8_t)IR_MO_RELAXED;
    (void)emit_inst(b, IR_STORE, IR_VOID, old_slot, init_v, ZEUS_IR_NONE);

    uint32_t loop_bb = ir_new_block(b->fn);
    uint32_t retry_bb = ir_new_block(b->fn);
    uint32_t done_bb = ir_new_block(b->fn);
    (void)emit_inst(b, IR_JMP, IR_VOID, loop_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);

    b->cur_bb = loop_bb;
    uint32_t cur_v = emit_inst(b, IR_LOAD, ir_ty, old_slot, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t r_cast = rhs_v;
    if (b->fn->insts[r_cast].type != ir_ty) {
        uint32_t sb = zeus_ir_type_bits(b->fn->insts[r_cast].type, b->target);
        uint32_t db = zeus_ir_type_bits(ir_ty, b->target);
        r_cast = emit_inst(b, db > sb ? IR_ZEXT : IR_TRUNC, ir_ty, r_cast, ZEUS_IR_NONE, ZEUS_IR_NONE);
    }
    uint32_t and_v = emit_inst(b, IR_AND, ir_ty, cur_v, r_cast, ZEUS_IR_NONE);
    uint32_t new_v = emit_inst(b, IR_NOT, ir_ty, and_v, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t actual = emit_inst(b, IR_CAS, ir_ty, addr, cur_v, new_v);
    b->fn->insts[actual].cmp = (uint8_t)order;
    uint32_t eq = emit_icmp(b, IR_CMP_EQ, actual, cur_v);
    (void)emit_inst(b, IR_BR, IR_VOID, eq, done_bb, retry_bb);

    b->cur_bb = retry_bb;
    (void)emit_inst(b, IR_STORE, IR_VOID, old_slot, actual, ZEUS_IR_NONE);
    (void)emit_inst(b, IR_JMP, IR_VOID, loop_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);

    b->cur_bb = done_bb;
    return return_new ? new_v : cur_v;
}

static uint32_t emit_atomic_rmw_c(IrBuilder *b, uint32_t addr, uint32_t rhs_v,
                                  const ZeusType *elem_ty, ZeusIrAtomicRmwOp rmw_op,
                                  ZeusIrMemOrder order, bool return_new) {
    if (elem_ty->kind == TY_PTR && (rmw_op == IR_RMW_ADD || rmw_op == IR_RMW_SUB)) {
        ZeusIrType ptr_int = b->target->ptr_size == 8u ? IR_I64 : IR_I32;
        uint32_t scaled = rhs_v;
        if (b->fn->insts[scaled].type != ptr_int) {
            uint32_t sbits = zeus_ir_type_bits(b->fn->insts[scaled].type, b->target);
            uint32_t pbits = zeus_ir_type_bits(ptr_int, b->target);
            ZeusIrOp cop = sbits > pbits ? IR_TRUNC : IR_SEXT;
            scaled = emit_inst(b, cop, ptr_int, scaled, ZEUS_IR_NONE, ZEUS_IR_NONE);
        }
        uint64_t esz = (elem_ty->base != NULL && elem_ty->base->size > 0u) ? elem_ty->base->size : 1u;
        if (esz > 1u) {
            scaled = emit_inst(b, IR_MUL, ptr_int, scaled, emit_const_i(b, ptr_int, esz), ZEUS_IR_NONE);
        }
        uint32_t old_i = emit_inst(b, IR_ATOMIC_RMW, ptr_int, addr, scaled, ZEUS_IR_NONE);
        b->fn->insts[old_i].cmp = (uint8_t)rmw_op;
        b->fn->insts[old_i].imm_u64 = (uint64_t)order;
        uint32_t res_i = return_new
                             ? emit_inst(b, rmw_op == IR_RMW_ADD ? IR_ADD : IR_SUB,
                                         ptr_int, old_i, scaled, ZEUS_IR_NONE)
                             : old_i;
        return emit_inst(b, IR_INTTOPTR, IR_PTR, res_i, ZEUS_IR_NONE, ZEUS_IR_NONE);
    }
    if (zeus_type_is_float(elem_ty) || elem_ty->kind == TY_BOOL) {
        ZeusBinOp bop = BIN_ADD;
        if (rmw_op == IR_RMW_SUB) { bop = BIN_SUB; }
        else if (rmw_op == IR_RMW_AND) { bop = BIN_BITAND; }
        else if (rmw_op == IR_RMW_OR) { bop = BIN_BITOR; }
        else if (rmw_op == IR_RMW_XOR) { bop = BIN_BITXOR; }
        return emit_atomic_compound_cas_loop(b, addr, elem_ty, bop, rhs_v, elem_ty,
                                             !return_new, order);
    }
    ZeusIrType ir_ty = ast_type_to_ir(elem_ty);
    uint32_t old = emit_inst(b, IR_ATOMIC_RMW, ir_ty, addr, rhs_v, ZEUS_IR_NONE);
    b->fn->insts[old].cmp = (uint8_t)rmw_op;
    b->fn->insts[old].imm_u64 = (uint64_t)order;
    if (!return_new) {
        return old;
    }
    ZeusIrOp alu = IR_ADD;
    if (rmw_op == IR_RMW_SUB) { alu = IR_SUB; }
    else if (rmw_op == IR_RMW_AND) { alu = IR_AND; }
    else if (rmw_op == IR_RMW_OR) { alu = IR_OR; }
    else if (rmw_op == IR_RMW_XOR) { alu = IR_XOR; }
    return emit_inst(b, alu, ir_ty, old, rhs_v, ZEUS_IR_NONE);
}

static uint32_t lower_inc_dec(IrBuilder *b, const ZeusExpr *target, bool is_inc, bool is_post) {
    uint32_t addr = lower_lvalue_addr(b, target);
    ZeusIrType ty = ast_type_to_ir(target->type);
    if (ty == IR_VOID) {
        zeus_diag_emit(b->diags, ZEUS_DIAG_ERROR, target->loc, "cannot increment/decrement non-scalar value");
        b->had_error = true;
        return emit_const_i(b, IR_I32, 0u);
    }
    if (target->type != NULL && target->type->is_atomic) {
        if (target->type->kind == TY_PTR) {
            ZeusIrType ptr_int = b->target->ptr_size == 8u ? IR_I64 : IR_I32;
            uint32_t one = emit_const_i(b, ptr_int, 1u);
            return emit_atomic_rmw_c(b, addr, one, target->type,
                                     is_inc ? IR_RMW_ADD : IR_RMW_SUB,
                                     IR_MO_SEQ_CST, !is_post);
        }
        if (zeus_ir_type_is_float(ty)) {
            uint32_t one = emit_const_f(b, ty, 1.0);
            return emit_atomic_compound_cas_loop(b, addr, target->type,
                                                 is_inc ? BIN_ADD : BIN_SUB,
                                                 one, target->type, is_post, IR_MO_SEQ_CST);
        }
        if (target->type->kind == TY_BOOL) {
            static const ZeusType k_ty_i32 = {
                .kind = TY_INT, .size = 4u, .align = 4u, .is_unsigned = false, .is_complete = true
            };
            uint32_t one = emit_const_i(b, IR_I32, 1u);
            return emit_atomic_compound_cas_loop(b, addr, target->type,
                                                 is_inc ? BIN_ADD : BIN_SUB,
                                                 one, &k_ty_i32, is_post, IR_MO_SEQ_CST);
        }
        uint32_t one = emit_const_i(b, ty, 1u);
        return emit_atomic_rmw_c(b, addr, one, target->type,
                                 is_inc ? IR_RMW_ADD : IR_RMW_SUB,
                                 IR_MO_SEQ_CST, !is_post);
    }
    bool is_bf = (target->kind == EXPR_MEMBER && target->member.field->is_bitfield);
    bool is_vol = (target->type != NULL && target->type->is_volatile) ||
                  (is_bf && target->member.field->type != NULL &&
                   target->member.field->type->is_volatile);
    if (is_int128(target->type)) {
        uint32_t old_slot = ZEUS_IR_NONE;
        if (is_post) {
            old_slot = emit_alloca_entry(b, 16u, 16u);
            emit_copy_mem(b, old_slot, addr, 16u);
        }
        uint32_t one = i128_make_const(b, 1u, 0u);
        uint32_t nv = emit_i128_binop(b, is_inc ? BIN_ADD : BIN_SUB,
                                      target->type->is_unsigned, addr, one);
        emit_copy_mem(b, addr, nv, 16u);
        return is_post ? old_slot : addr;
    }
    if (is_ldouble16(target->type)) {
        uint32_t old_slot = ZEUS_IR_NONE;
        if (is_post) {
            old_slot = emit_alloca_entry(b, 16u, 16u);
            emit_copy_mem(b, old_slot, addr, 16u);
        }
        uint32_t one = emit_const_ld16(b, 1.0);
        uint32_t nv = lower_binop_value(b, is_inc ? BIN_ADD : BIN_SUB, target->type, addr, one);
        emit_copy_mem(b, addr, nv, 16u);
        return is_post ? old_slot : addr;
    }
    uint32_t old_v = is_bf ? emit_bitfield_load(b, addr, target->member.field, is_vol)
                           : emit_inst(b, IR_LOAD, ty, addr, ZEUS_IR_NONE, ZEUS_IR_NONE);
    if (!is_bf && is_vol) { b->fn->insts[old_v].is_volatile = true; }

    uint32_t new_v = ZEUS_IR_NONE;
    if (target->type->kind == TY_BOOL) {
        uint32_t v32 = emit_inst(b, IR_ZEXT, IR_I32, old_v, ZEUS_IR_NONE, ZEUS_IR_NONE);
        uint32_t one = emit_const_i(b, IR_I32, 1u);
        uint32_t sum = emit_inst(b, is_inc ? IR_ADD : IR_SUB, IR_I32, v32, one, ZEUS_IR_NONE);
        uint32_t cmp = emit_bool_cond(b, sum);
        new_v = emit_inst(b, IR_TRUNC, IR_I8, cmp, ZEUS_IR_NONE, ZEUS_IR_NONE);
    } else if (target->type->kind == TY_F16) {
        static const ZeusType k_ty_f32_inc = {
            .kind = TY_FLOAT, .size = 4u, .align = 4u, .is_complete = true
        };
        uint32_t old_f = emit_convert(b, old_v, target->type, &k_ty_f32_inc);
        uint32_t one = emit_const_f(b, IR_F32, 1.0);
        uint32_t sum_f = emit_inst(b, is_inc ? IR_FADD : IR_FSUB, IR_F32, old_f, one, ZEUS_IR_NONE);
        new_v = emit_convert(b, sum_f, &k_ty_f32_inc, target->type);
    } else if (zeus_ir_type_is_float(ty)) {
        uint32_t one = emit_const_f(b, ty, 1.0);
        new_v = emit_inst(b, is_inc ? IR_FADD : IR_FSUB, ty, old_v, one, ZEUS_IR_NONE);
    } else if (ty == IR_PTR) {
        uint64_t step = target->type->base != NULL && target->type->base->size > 0u
                            ? target->type->base->size
                            : 1u;
        ZeusIrType ptr_int = b->target->ptr_size == 8u ? IR_I64 : IR_I32;
        uint32_t step_v = emit_const_i(b, ptr_int, step);
        new_v = lower_binop_value(b, is_inc ? BIN_ADD : BIN_SUB, target->type, old_v, step_v);
    } else {
        uint32_t one = emit_const_i(b, ty, 1u);
        if ((b->ubsan_flags & ZEUS_UBSAN_SIGNED_OVF) != 0u) {
            new_v = lower_binop_value(b, is_inc ? BIN_ADD : BIN_SUB, target->type, old_v, one);
        } else {
            new_v = emit_inst(b, is_inc ? IR_ADD : IR_SUB, ty, old_v, one, ZEUS_IR_NONE);
        }
    }
    if (is_bf) {
        emit_bitfield_store(b, addr, target->member.field, new_v, is_vol);
        return is_post ? old_v : emit_bitfield_load(b, addr, target->member.field, is_vol);
    }
    uint32_t st_id = emit_inst(b, IR_STORE, IR_VOID, addr, new_v, ZEUS_IR_NONE);
    if (is_vol) { b->fn->insts[st_id].is_volatile = true; }
    return is_post ? old_v : new_v;
}

typedef struct ScOutParamRec {
    const ZeusVar *var;
    uint32_t arg_idx;
    uint32_t old_p;
} ScOutParamRec;

uint32_t lower_call_general(IrBuilder *b, const ZeusExpr *e, ZeusIrType ty,
                                   uint32_t **out_eval_args) {
    uint32_t n = e->call.arg_count;
    uint32_t *eval_args = NULL;
    ZeusAbiType *arg_abis = NULL;
    ScWidePtr *arg_wides = NULL;
    ScOutParamRec *out_recs = NULL;
    uint32_t out_cnt = 0u;
    bool is_strto = false;
    ScWidePtr strto_arg0_w;
    memset(&strto_arg0_w, 0, sizeof(strto_arg0_w));
    strto_arg0_w.ptr = ZEUS_IR_NONE;
    strto_arg0_w.lo = ZEUS_IR_NONE;
    strto_arg0_w.hi = ZEUS_IR_NONE;
    const ZeusType *callee_fty = NULL;
    if (e->call.callee->kind == EXPR_FUNC_REF) {
        callee_fty = e->call.callee->func_ref->type;
    } else if (e->call.callee->type != NULL) {
        callee_fty = (e->call.callee->type->kind == TY_PTR &&
                      e->call.callee->type->base != NULL &&
                      e->call.callee->type->base->kind == TY_FUNC)
                         ? e->call.callee->type->base
                         : e->call.callee->type;
    }
    if (n > 0u) {
        eval_args = ZEUS_ARENA_NEW_ARRAY(b->arena, uint32_t, n);
        arg_abis = ZEUS_ARENA_NEW_ARRAY(b->arena, ZeusAbiType, n);
        if (b->safec_mode && !b->safec_no_bounds && !b->safec_in_unsafe_stmt) {
            arg_wides = ZEUS_ARENA_NEW_ARRAY(b->arena, ScWidePtr, n);
        }
        bool capture_strto_arg0 = false;
        if (b->safec_mode && !b->safec_no_bounds && b->local_lo_allocas != NULL) {
            is_strto = safec_is_strto_func(e->call.callee);
            for (uint32_t i = 0u; i < n; i++) {
                if (safec_out_param_wide_var(b, e->call.args[i]) != NULL) {
                    out_cnt++;
                }
            }
            if (out_cnt > 0u) {
                out_recs = ZEUS_ARENA_NEW_ARRAY(b->arena, ScOutParamRec, out_cnt);
                uint32_t oi = 0u;
                for (uint32_t i = 0u; i < n; i++) {
                    const ZeusVar *ov = safec_out_param_wide_var(b, e->call.args[i]);
                    if (ov != NULL) {
                        out_recs[oi].var = ov;
                        out_recs[oi].arg_idx = i;
                        out_recs[oi].old_p = ZEUS_IR_NONE;
                        oi++;
                    }
                }
                if (is_strto && n >= 2u &&
                    safec_out_param_wide_var(b, e->call.args[1]) != NULL &&
                    e->call.args[0]->type != NULL && e->call.args[0]->type->kind == TY_PTR) {
                    capture_strto_arg0 = true;
                }
            }
        }
        for (uint32_t i = 0u; i < n; i++) {
            arg_abis[i] = zeus_classify_abi_type(e->call.args[i]->type, b->target);
            bool win_ptr_arg = (b->target->abi == ZEUS_ABI_X86_64_WIN64 &&
                                arg_abis[i].kind == ABI_STRUCT_REGS &&
                                arg_abis[i].sysv_eb[0] == 2u && arg_abis[i].sysv_eb[1] == 3u);
            if (arg_abis[i].kind == ABI_STRUCT_INDIRECT || win_ptr_arg) {
                /* Caller makes a copy so callee mutating by-value struct never alters caller */
                uint32_t src = lower_expr(b, e->call.args[i]);
                uint32_t copy_slot = emit_alloca_entry(b, e->call.args[i]->type->size,
                                                       e->call.args[i]->type->align);
                emit_copy_typed(b, copy_slot, src, e->call.args[i]->type);
                eval_args[i] = copy_slot;
            } else if (arg_wides != NULL && e->call.args[i]->type != NULL &&
                       e->call.args[i]->type->kind == TY_PTR) {
                lower_wide_ptr(b, e->call.args[i], &arg_wides[i]);
                eval_args[i] = arg_wides[i].ptr;
                if (i == 0u && capture_strto_arg0) {
                    strto_arg0_w = arg_wides[0];
                }
            } else if (i == 0u && capture_strto_arg0) {
                lower_wide_ptr(b, e->call.args[0], &strto_arg0_w);
                eval_args[0] = strto_arg0_w.ptr;
            } else {
                eval_args[i] = lower_expr(b, e->call.args[i]);
            }
        }
        const char *callee_name = (e->call.callee->kind == EXPR_FUNC_REF &&
                                   e->call.callee->func_ref != NULL)
                                      ? e->call.callee->func_ref->name.ptr
                                      : NULL;
        /* Safe C call-site bounds & ntBounded verification */
        if (b->safec_mode && !b->safec_no_bounds && b->safec_in_unsafe_stmt &&
            callee_fty != NULL && callee_fty->kind == TY_FUNC) {
            /* Track suppressed call-site runtime checks for -Wunused-unsafe (ZEUS-046) */
            bool is_mem_op = (callee_name != NULL &&
                              (strcmp(callee_name, "memcpy") == 0 ||
                               strcmp(callee_name, "memmove") == 0 ||
                               strcmp(callee_name, "memset") == 0 ||
                               strcmp(callee_name, "memcmp") == 0 ||
                               strcmp(callee_name, "__builtin_memcpy") == 0 ||
                               strcmp(callee_name, "__builtin_memmove") == 0 ||
                               strcmp(callee_name, "__builtin_memset") == 0 ||
                               strcmp(callee_name, "__builtin_memcmp") == 0));
            if (is_mem_op && n >= 3u) {
                safec_mark_ir_unsafe_used(b);
            }
            for (uint32_t i = 0u; i < n && i < callee_fty->param_count; i++) {
                const ZeusType *pt = callee_fty->param_types[i];
                if (pt == NULL || pt->kind != TY_PTR) { continue; }
                if ((e->call.args[i]->safec_flags & SC_EXPR_BOUNDS_PROVEN) != 0u) { continue; }
                if ((safec_type_is_nt_ptr(pt) && e->call.args[i]->kind != EXPR_STR_LIT &&
                     !safec_type_is_nt_ptr(e->call.args[i]->type)) ||
                    (pt->safec != NULL && safec_is_counted_or_sized(pt->safec->bounds_kind))) {
                    safec_mark_ir_unsafe_used(b);
                    break;
                }
            }
        }
        if (arg_wides != NULL && callee_fty != NULL && callee_fty->kind == TY_FUNC) {
            bool is_strnlen = (callee_name != NULL && strcmp(callee_name, "strnlen") == 0);
            for (uint32_t i = 0u; i < n && i < callee_fty->param_count; i++) {
                const ZeusType *pt = callee_fty->param_types[i];
                if (pt == NULL || pt->kind != TY_PTR || !arg_wides[i].has_bounds) {
                    continue;
                }
                if ((e->call.args[i]->safec_flags & SC_EXPR_BOUNDS_PROVEN) != 0u) {
                    continue;
                }
                bool param_is_nullable = safec_type_is_nullable(pt) ||
                                         safec_os_param_accepts_null(b, e->call.callee, i);
                if (is_strnlen && i == 0u && n >= 2u && !arg_wides[0].is_nt) {
                    emit_safec_strnlen_check(b, &arg_wides[0], eval_args[1],
                                             e->call.args[1]->type, e->call.args[0]->loc);
                } else if (safec_type_is_nt_ptr(pt) && !arg_wides[i].is_nt) {
                    if (param_is_nullable) {
                        ZeusIrType pi = b->target->ptr_size == 8u ? IR_I64 : IR_I32;
                        uint32_t p_i = emit_inst(b, IR_PTRTOINT, pi, arg_wides[i].ptr,
                                                 ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t is_null = emit_icmp(b, IR_CMP_EQ, p_i, emit_const_i(b, pi, 0u));
                        uint32_t check_bb = ir_new_block(b->fn);
                        uint32_t cont_bb = ir_new_block(b->fn);
                        (void)emit_inst(b, IR_BR, IR_VOID, is_null, cont_bb, check_bb);
                        b->cur_bb = check_bb;
                        (void)emit_safec_nt_scan(b, &arg_wides[i], e->call.args[i]->loc);
                        (void)emit_inst(b, IR_JMP, IR_VOID, cont_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        b->cur_bb = cont_bb;
                    } else {
                        (void)emit_safec_nt_scan(b, &arg_wides[i], e->call.args[i]->loc);
                    }
                } else if (pt->safec != NULL && safec_is_counted_or_sized(pt->safec->bounds_kind)) {
                    uint32_t req_hi = ZEUS_IR_NONE;
                    bool or_null = (pt->safec->bounds_kind == SC_BND_COUNTED_BY_OR_NULL ||
                                    pt->safec->bounds_kind == SC_BND_SIZED_BY_OR_NULL ||
                                    param_is_nullable);
                    uint64_t const_cnt = 0u;
                    const ZeusType *cnt_ty = NULL;
                    if (pt->safec->bounds_ref_param >= 0 &&
                        (uint32_t)pt->safec->bounds_ref_param < n) {
                        uint32_t ci_idx = (uint32_t)pt->safec->bounds_ref_param;
                        uint64_t esz = (pt->safec->bounds_kind == SC_BND_SIZED_BY ||
                                        pt->safec->bounds_kind == SC_BND_SIZED_BY_OR_NULL)
                                           ? 1u
                                           : (pt->base != NULL && pt->base->size > 0u
                                                  ? pt->base->size : 1u);
                        req_hi = emit_safec_hi_from_count(
                            b, arg_wides[i].ptr, eval_args[ci_idx],
                            e->call.args[ci_idx]->type, esz, or_null, e->call.args[i]->loc);
                    } else if (pt->safec->bounds_ref_param < 0 &&
                               safec_meta_eval_const_count(pt->safec, &const_cnt, &cnt_ty)) {
                        req_hi = emit_safec_hi_from_const_meta(
                            b, arg_wides[i].ptr, pt, pt->safec, const_cnt, cnt_ty,
                            e->call.args[i]->loc);
                    }
                    if (req_hi != ZEUS_IR_NONE) {
                        ZeusIrType pi = b->target->ptr_size == 8u ? IR_I64 : IR_I32;
                        uint32_t p_i = emit_inst(b, IR_PTRTOINT, pi, arg_wides[i].ptr, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t lo_i = emit_inst(b, IR_PTRTOINT, pi, arg_wides[i].lo, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t hi_i = emit_inst(b, IR_PTRTOINT, pi, arg_wides[i].hi, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t rhi_i = emit_inst(b, IR_PTRTOINT, pi, req_hi, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t bad_lo = emit_icmp(b, IR_CMP_ULT, p_i, lo_i);
                        uint32_t bad_hi = emit_icmp(b, IR_CMP_UGT, rhi_i, hi_i);
                        uint32_t bad = emit_inst(b, IR_OR, IR_I32, bad_lo, bad_hi, ZEUS_IR_NONE);
                        if (or_null) {
                            uint32_t nz = emit_icmp(b, IR_CMP_NE, p_i, emit_const_i(b, pi, 0u));
                            bad = emit_inst(b, IR_AND, IR_I32, bad, nz, ZEUS_IR_NONE);
                        }
                        emit_safec_trap_if(b, bad, "call buffer argument smaller than count",
                                           e->call.args[i]->loc);
                    }
                }
            }
            if (callee_name != NULL) {
                emit_safec_mem_call_checks(b, callee_name, arg_wides, eval_args,
                                           (const ZeusExpr *const *)e->call.args, n, e->loc);
            }
        }
    }
    if (out_eval_args != NULL) {
        *out_eval_args = eval_args;
    }

    if (b->fn->arg_pool_count + n > b->fn->arg_pool_cap) {
        uint32_t next_cap = b->fn->arg_pool_cap != 0u ? b->fn->arg_pool_cap * 2u : 32u;
        while (next_cap < b->fn->arg_pool_count + n) {
            next_cap *= 2u;
        }
        uint32_t *next = (uint32_t *)realloc(b->fn->arg_pool, sizeof(uint32_t) * next_cap);
        ZEUS_ASSERT(next != NULL);
        b->fn->arg_pool = next;
        b->fn->arg_pool_cap = next_cap;
    }
    uint32_t arg_start = b->fn->arg_pool_count;
    for (uint32_t i = 0u; i < n; i++) {
        b->fn->arg_pool[b->fn->arg_pool_count++] = eval_args[i];
    }

    uint32_t callee_val = ZEUS_IR_NONE;
    if (e->call.callee->kind != EXPR_FUNC_REF) {
        callee_val = lower_expr(b, e->call.callee);
    }

    /* Capture pre-call pointer values for any wide-ptr local out-parameters */
    for (uint32_t oi = 0u; oi < out_cnt; oi++) {
        uint32_t oid = out_recs[oi].var->id;
        out_recs[oi].old_p = emit_inst(b, IR_LOAD, IR_PTR, b->local_allocas[oid],
                                       ZEUS_IR_NONE, ZEUS_IR_NONE);
    }

    ZeusAbiType ret_abi = zeus_classify_abi_type(e->type, b->target);
    uint32_t ret_slot = ZEUS_IR_NONE;
    ZeusIrType call_res_ty = ty;
    if (ret_abi.kind != ABI_SCALAR) {
        ret_slot = emit_alloca_entry(b, e->type->size, e->type->align);
        call_res_ty = IR_VOID;
    }

    ZeusIrCallInfo *ci = ZEUS_ARENA_NEW(b->arena, ZeusIrCallInfo);
    ZeusIrInst *ins = ir_alloc_inst(b->fn, IR_CALL, call_res_ty);
    if (e->call.callee->kind == EXPR_FUNC_REF) {
        ZeusFunc *cf = e->call.callee->func_ref;
        mark_func_needed(b, cf);
        ins->sym = cf->asm_name.ptr != NULL ? cf->asm_name : cf->name;
        ci->is_variadic = cf->type->is_variadic;
        ci->fixed_arg_count = cf->type->param_count;
    } else {
        const ZeusType *ft = e->call.callee->type;
        if (ft->kind == TY_PTR && ft->base != NULL && ft->base->kind == TY_FUNC) {
            ft = ft->base;
        }
        ins->a = callee_val;
        ci->is_variadic = ft->kind == TY_FUNC ? ft->is_variadic : false;
        ci->fixed_arg_count = ft->kind == TY_FUNC ? ft->param_count : n;
    }
    ci->arg_abis = arg_abis;
    ci->ret_abi = ret_abi;
    ins->arg_start = arg_start;
    ins->arg_count = n;
    ins->call_ret_ptr = ret_slot;
    ins->call = ci;
    uint32_t id = ins->id;
    ir_append_inst_b(b, id);

    /* Safe C: refresh {lo, hi} slots for wide local pointers passed via &local_var */
    for (uint32_t oi = 0u; oi < out_cnt; oi++) {
        const ZeusVar *ov = out_recs[oi].var;
        uint32_t oid = ov->id;
        uint32_t new_p = emit_inst(b, IR_LOAD, IR_PTR, b->local_allocas[oid],
                                   ZEUS_IR_NONE, ZEUS_IR_NONE);
        if (ov->type != NULL && ov->type->is_volatile) {
            b->fn->insts[new_p].is_volatile = true;
        }
        uint64_t esz = (ov->type != NULL && ov->type->base != NULL && ov->type->base->size > 0u)
                           ? ov->type->base->size : 1u;
        const ZeusSafeCTypeMeta *om = (ov->type != NULL) ? ov->type->safec : NULL;
        if (is_strto && out_recs[oi].arg_idx == 1u && strto_arg0_w.has_bounds) {
            uint32_t null_p = emit_const_i(b, IR_PTR, 0u);
            uint32_t is_null = emit_icmp(b, IR_CMP_EQ, new_p, null_p);
            uint32_t res_lo = emit_inst(b, IR_SELECT, IR_PTR, is_null, null_p, strto_arg0_w.lo);
            uint32_t res_hi = emit_inst(b, IR_SELECT, IR_PTR, is_null, null_p, strto_arg0_w.hi);
            (void)emit_inst(b, IR_STORE, IR_VOID, b->local_lo_allocas[oid], res_lo, ZEUS_IR_NONE);
            (void)emit_inst(b, IR_STORE, IR_VOID, b->local_hi_allocas[oid], res_hi, ZEUS_IR_NONE);
        } else if (om != NULL && safec_is_counted_or_sized(om->bounds_kind) &&
                   om->bounds_expr != NULL) {
            /* ZEUS-020: refresh local __counted_by(n)/__sized_by(n) bound from updated count */
            uint32_t cnt_v = lower_expr(b, om->bounds_expr);
            uint64_t cesz = (om->bounds_kind == SC_BND_SIZED_BY ||
                             om->bounds_kind == SC_BND_SIZED_BY_OR_NULL)
                                ? 1u : esz;
            bool or_null = (om->bounds_kind == SC_BND_COUNTED_BY_OR_NULL ||
                            om->bounds_kind == SC_BND_SIZED_BY_OR_NULL ||
                            om->nullability == SC_NULL_NULLABLE);
            uint32_t new_hi = emit_safec_hi_from_count(b, new_p, cnt_v, om->bounds_expr->type,
                                                       cesz, or_null, e->loc);
            (void)emit_inst(b, IR_STORE, IR_VOID, b->local_lo_allocas[oid], new_p, ZEUS_IR_NONE);
            (void)emit_inst(b, IR_STORE, IR_VOID, b->local_hi_allocas[oid], new_hi, ZEUS_IR_NONE);
        } else if (om != NULL && om->bounds_kind == SC_BND_ENDED_BY &&
                   om->bounds_expr != NULL) {
            uint32_t new_hi = lower_expr(b, om->bounds_expr);
            (void)emit_inst(b, IR_STORE, IR_VOID, b->local_lo_allocas[oid], new_p, ZEUS_IR_NONE);
            (void)emit_inst(b, IR_STORE, IR_VOID, b->local_hi_allocas[oid], new_hi, ZEUS_IR_NONE);
        } else {
            uint32_t single_hi = emit_safec_single_hi(b, new_p, esz);
            uint32_t same_p = emit_icmp(b, IR_CMP_EQ, new_p, out_recs[oi].old_p);
            uint32_t old_lo = emit_inst(b, IR_LOAD, IR_PTR, b->local_lo_allocas[oid],
                                        ZEUS_IR_NONE, ZEUS_IR_NONE);
            uint32_t old_hi = emit_inst(b, IR_LOAD, IR_PTR, b->local_hi_allocas[oid],
                                        ZEUS_IR_NONE, ZEUS_IR_NONE);
            uint32_t res_lo = emit_inst(b, IR_SELECT, IR_PTR, same_p, old_lo, new_p);
            uint32_t res_hi = emit_inst(b, IR_SELECT, IR_PTR, same_p, old_hi, single_hi);
            (void)emit_inst(b, IR_STORE, IR_VOID, b->local_lo_allocas[oid], res_lo, ZEUS_IR_NONE);
            (void)emit_inst(b, IR_STORE, IR_VOID, b->local_hi_allocas[oid], res_hi, ZEUS_IR_NONE);
        }
    }

    return ret_slot != ZEUS_IR_NONE ? ret_slot : id;
}

uint32_t lower_expr(IrBuilder *b, const ZeusExpr *e) {
    ZEUS_ASSERT(e != NULL);
    if ((b->record_lines || b->ubsan_flags != 0u) && e->loc.line != 0u) {
        b->cur_line = e->loc.line;
    }
    if (b->ubsan_flags != 0u && e->loc.filename != NULL && e->loc.filename[0] != '\0') {
        b->cur_file = e->loc.filename;
    }
    ZeusIrType ty = ast_type_to_ir(e->type);

    switch (e->kind) {
        case EXPR_INT_LIT:
            if (is_int128(e->type)) {
                return i128_make_const(b, e->int_val, 0u);
            }
            return emit_const_i(b, ty, e->int_val);

        case EXPR_FLOAT_LIT:
            if (is_ldouble16(e->type)) {
                return emit_const_ld16(b, e->float_val);
            }
            return emit_const_f(b, ty, e->float_val);

        case EXPR_STR_LIT: {
            uint32_t al = (e->type != NULL && e->type->base != NULL && e->type->base->align > 1u)
                              ? e->type->base->align
                              : 1u;
            ZeusStr sym = intern_rodata_string_aligned(b, e->str_val, al);
            ZeusIrInst *ins = ir_alloc_inst(b->fn, IR_SYM_ADDR, IR_PTR);
            ins->sym = sym;
            uint32_t id = ins->id;
            ir_append_inst_b(b, id);
            return id;
        }

        case EXPR_VAR:
        case EXPR_GLOBAL: {
            uint32_t addr = lower_lvalue_addr(b, e);
            if (e->type->is_atomic) {
                return emit_atomic_load_c(b, e->loc, addr, e->type, IR_MO_SEQ_CST);
            }
            if (is_mem_value(e->type)) {
                return addr;
            }
            uint32_t ld = emit_inst(b, IR_LOAD, ty, addr, ZEUS_IR_NONE, ZEUS_IR_NONE);
            if (e->type->is_volatile) { b->fn->insts[ld].is_volatile = true; }
            if (b->safec_mode && !b->safec_no_bounds &&
                e->kind == EXPR_GLOBAL && ty == IR_PTR &&
                (e->safec_flags & SC_EXPR_NEEDS_NULL_TRAP) != 0u) {
                if (b->safec_in_unsafe_stmt) {
                    safec_mark_ir_unsafe_used(b);
                } else {
                    emit_safec_null_check(b, ld, e->loc);
                }
            }
            return ld;
        }

        case EXPR_MEMBER: {
            uint32_t addr = lower_lvalue_addr(b, e);
            if (e->type->is_atomic) {
                return emit_atomic_load_c(b, e->loc, addr, e->type, IR_MO_SEQ_CST);
            }
            if (is_mem_value(e->type)) {
                return addr;
            }
            if (e->member.field->is_bitfield) {
                bool is_vol = (e->type != NULL && e->type->is_volatile) ||
                              (e->member.field->type != NULL && e->member.field->type->is_volatile);
                return emit_bitfield_load(b, addr, e->member.field, is_vol);
            }
            uint32_t ld = emit_inst(b, IR_LOAD, ty, addr, ZEUS_IR_NONE, ZEUS_IR_NONE);
            if (e->type->is_volatile) { b->fn->insts[ld].is_volatile = true; }
            if (b->safec_mode && !b->safec_no_bounds &&
                ty == IR_PTR && (e->safec_flags & SC_EXPR_NEEDS_NULL_TRAP) != 0u) {
                if (b->safec_in_unsafe_stmt) {
                    safec_mark_ir_unsafe_used(b);
                } else {
                    emit_safec_null_check(b, ld, e->loc);
                }
            }
            return ld;
        }

        case EXPR_COMPOUND_LIT: {
            uint32_t addr = lower_lvalue_addr(b, e);
            if (e->type->is_atomic) {
                return emit_atomic_load_c(b, e->loc, addr, e->type, IR_MO_SEQ_CST);
            }
            if (is_mem_value(e->type)) {
                return addr;
            }
            uint32_t ld = emit_inst(b, IR_LOAD, ty, addr, ZEUS_IR_NONE, ZEUS_IR_NONE);
            if (e->type->is_volatile) { b->fn->insts[ld].is_volatile = true; }
            return ld;
        }

        case EXPR_STMT_EXPR: {
            lower_stmt(b, e->stmt_expr.block);
            if (e->stmt_expr.result != NULL) {
                return lower_expr(b, e->stmt_expr.result);
            }
            return ZEUS_IR_NONE;
        }

        case EXPR_FUNC_REF: {
            mark_func_needed(b, e->func_ref);
            ZeusIrInst *ins = ir_alloc_inst(b->fn, IR_GLOBAL_ADDR, IR_PTR);
            ins->sym = e->func_ref->asm_name.ptr != NULL ? e->func_ref->asm_name : e->func_ref->name;
            uint32_t id = ins->id;
            ir_append_inst_b(b, id);
            return id;
        }

        case EXPR_CAST: {
            uint32_t v = lower_expr(b, e->cast.operand);
            if (e->type->kind == TY_VOID) {
                return ZEUS_IR_NONE;
            }
            if (e->type->kind == TY_STRUCT || e->type->kind == TY_UNION ||
                e->type->kind == TY_VECTOR) {
                return v;
            }
            return emit_convert(b, v, e->cast.operand->type, e->type);
        }

        case EXPR_UNARY: {
            switch (e->unary.op) {
                case UN_POS:
                    return lower_expr(b, e->unary.operand);
                case UN_NEG: {
                    uint32_t v = lower_expr(b, e->unary.operand);
                    if (e->type != NULL && e->type->kind == TY_F16) {
                        return emit_inst(b, IR_XOR, IR_I16, v, emit_const_i(b, IR_I16, 0x8000u), ZEUS_IR_NONE);
                    }
                    if (is_int128(e->type)) {
                        uint32_t lo = ZEUS_IR_NONE, hi = ZEUS_IR_NONE;
                        uint32_t nlo = ZEUS_IR_NONE, nhi = ZEUS_IR_NONE;
                        i128_load_pair(b, v, &lo, &hi);
                        i128_neg_pair(b, lo, hi, &nlo, &nhi);
                        return i128_make_pair(b, nlo, nhi);
                    }
                    if (is_ldouble16(e->type)) {
                        if (b->target->arch == ZEUS_ARCH_ARM64 || b->target->arch == ZEUS_ARCH_RISCV64) {
                            uint32_t res_slot = emit_alloca_entry(b, 16u, 16u);
                            uint32_t lo = emit_inst(b, IR_LOAD, IR_I64, v, ZEUS_IR_NONE, ZEUS_IR_NONE);
                            uint32_t phi_src = emit_ptr_offset(b, v, 8u);
                            uint32_t hi = emit_inst(b, IR_LOAD, IR_I64, phi_src, ZEUS_IR_NONE, ZEUS_IR_NONE);
                            uint32_t sbit = emit_const_i(b, IR_I64, UINT64_C(1) << 63);
                            uint32_t nhi = emit_inst(b, IR_XOR, IR_I64, hi, sbit, ZEUS_IR_NONE);
                            (void)emit_inst(b, IR_STORE, IR_VOID, res_slot, lo, ZEUS_IR_NONE);
                            uint32_t phi_dst = emit_ptr_offset(b, res_slot, 8u);
                            (void)emit_inst(b, IR_STORE, IR_VOID, phi_dst, nhi, ZEUS_IR_NONE);
                            return res_slot;
                        }
                        ZeusAbiType ld_abi = make_ld16_abi(b->target);
                        ZeusAbiType aa[1] = { ld_abi };
                        uint32_t args[1] = { v };
                        return emit_ld16_helper_call(b, "__zeus_f80_neg", 1u, args, aa, IR_PTR, ld_abi);
                    }
                    if (b->safec_mode && !b->safec_no_bounds &&
                        (b->safec_flags & ZEUS_SAFEC_OVERFLOW_TRAP) != 0u &&
                        !zeus_ir_type_is_float(ty) && !e->type->is_unsigned &&
                        e->type->kind != TY_BOOL && (ty == IR_I32 || ty == IR_I64)) {
                        if (b->safec_in_unsafe_stmt) {
                            safec_mark_ir_unsafe_used(b);
                        } else if ((e->safec_flags & SC_EXPR_OVERFLOW_PROVEN) == 0u) {
                            uint32_t bits = zeus_ir_type_bits(ty, b->target);
                            uint64_t min_u = UINT64_C(1) << (bits - 1u);
                            uint32_t is_min = emit_icmp(b, IR_CMP_EQ, v, emit_const_i(b, ty, min_u));
                            emit_safec_trap_if(b, is_min, "signed integer overflow in negation", e->loc);
                        }
                    } else if ((b->ubsan_flags & ZEUS_UBSAN_SIGNED_OVF) != 0u &&
                               !zeus_ir_type_is_float(ty) && !e->type->is_unsigned &&
                               e->type->kind != TY_BOOL && (ty == IR_I32 || ty == IR_I64)) {
                        uint32_t bits = zeus_ir_type_bits(ty, b->target);
                        uint64_t min_u = UINT64_C(1) << (bits - 1u);
                        uint32_t is_min = emit_icmp(b, IR_CMP_EQ, v, emit_const_i(b, ty, min_u));
                        emit_ubsan_trap_if(b, is_min, e->loc, "signed integer overflow in negation");
                    }
                    return emit_inst(b, zeus_ir_type_is_float(ty) ? IR_FNEG : IR_NEG, ty,
                                     v, ZEUS_IR_NONE, ZEUS_IR_NONE);
                }
                case UN_BITNOT: {
                    uint32_t v = lower_expr(b, e->unary.operand);
                    if (e->type != NULL && e->type->kind == TY_F16) {
                        return emit_inst(b, IR_XOR, IR_I16, v, emit_const_i(b, IR_I16, 0x8000u), ZEUS_IR_NONE);
                    }
                    if (is_int128(e->type)) {
                        uint32_t lo = ZEUS_IR_NONE, hi = ZEUS_IR_NONE;
                        i128_load_pair(b, v, &lo, &hi);
                        uint32_t nlo = emit_inst(b, IR_NOT, IR_I64, lo, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t nhi = emit_inst(b, IR_NOT, IR_I64, hi, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        return i128_make_pair(b, nlo, nhi);
                    }
                    if (zeus_ir_type_is_float(ty) || ty == IR_VOID || ty == IR_PTR) {
                        zeus_diag_emit(b->diags, ZEUS_DIAG_ERROR, e->loc, "invalid operand to '~'");
                        b->had_error = true;
                        return emit_const_i(b, IR_I32, 0u);
                    }
                    return emit_inst(b, IR_NOT, ty, v, ZEUS_IR_NONE, ZEUS_IR_NONE);
                }
                case UN_LOGNOT: {
                    uint32_t v = lower_expr(b, e->unary.operand);
                    if (is_int128(e->unary.operand->type)) {
                        uint32_t lo = ZEUS_IR_NONE, hi = ZEUS_IR_NONE;
                        i128_load_pair(b, v, &lo, &hi);
                        uint32_t comb = emit_inst(b, IR_OR, IR_I64, lo, hi, ZEUS_IR_NONE);
                        return emit_icmp(b, IR_CMP_EQ, comb, emit_const_i(b, IR_I64, 0u));
                    }
                    if (is_ldouble16(e->unary.operand->type)) {
                        uint32_t z = emit_const_ld16(b, 0.0);
                        return emit_ld16_cmp(b, BIN_EQ, v, z);
                    }
                    ZeusIrType vty = b->fn->insts[v].type;
                    if (zeus_ir_type_is_float(vty)) {
                        uint32_t zero = emit_const_f(b, vty, 0.0);
                        return emit_fcmp(b, IR_CMP_EQ, v, zero);
                    }
                    uint32_t zero = emit_const_i(b, vty, 0u);
                    return emit_icmp(b, IR_CMP_EQ, v, zero);
                }
                case UN_DEREF: {
                    uint32_t ptr = lower_deref_ptr_checked(b, e->unary.operand, e->type,
                                                           e->safec_flags, e->loc);
                    if (e->type->is_atomic) {
                        return emit_atomic_load_c(b, e->loc, ptr, e->type, IR_MO_SEQ_CST);
                    }
                    if (is_mem_value(e->type) || e->type->kind == TY_FUNC) {
                        return ptr;
                    }
                    if (ty == IR_VOID) {
                        zeus_diag_emit(b->diags, ZEUS_DIAG_ERROR, e->loc, "cannot dereference void pointer");
                        b->had_error = true;
                        return emit_const_i(b, IR_I32, 0u);
                    }
                    uint32_t ld = emit_inst(b, IR_LOAD, ty, ptr, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    if (e->type->is_volatile) { b->fn->insts[ld].is_volatile = true; }
                    return ld;
                }
                case UN_ADDR:
                    if (!e->unary.is_decay &&
                        e->unary.operand->kind == EXPR_UNARY &&
                        e->unary.operand->unary.op == UN_DEREF) {
                        return lower_expr(b, e->unary.operand->unary.operand);
                    }
                    {
                        bool saved_addr = b->in_addr_of;
                        /* Only explicit '&expr' suppresses UBSan deref checks (for offsetof);
                         * implicit array-to-pointer decay (e.g. p->arr[0]) must still check p! */
                        if (!e->unary.is_decay) {
                            b->in_addr_of = true;
                        }
                        uint32_t addr_res = lower_lvalue_addr(b, e->unary.operand);
                        b->in_addr_of = saved_addr;
                        return addr_res;
                    }
                case UN_PRE_INC:
                    return lower_inc_dec(b, e->unary.operand, true, false);
                case UN_PRE_DEC:
                    return lower_inc_dec(b, e->unary.operand, false, false);
            }
            ZEUS_UNREACHABLE();
        }

        case EXPR_POST_INC:
            return lower_inc_dec(b, e->unary.operand, true, true);

        case EXPR_POST_DEC:
            return lower_inc_dec(b, e->unary.operand, false, true);

        case EXPR_BINARY: {
            if (e->binary.op == BIN_LOGAND || e->binary.op == BIN_LOGOR) {
                bool is_and = e->binary.op == BIN_LOGAND;
                uint32_t slot = emit_alloca_entry(b, 4u, 4u);
                uint32_t rhs_bb = ir_new_block(b->fn);
                uint32_t short_bb = ir_new_block(b->fn);
                uint32_t merge_bb = ir_new_block(b->fn);

                uint32_t lhs_v = lower_expr(b, e->binary.lhs);
                uint32_t lhs_cond = emit_bool_cond_typed(b, lhs_v, e->binary.lhs->type);
                (void)emit_inst(b, IR_BR, IR_VOID, lhs_cond,
                                is_and ? rhs_bb : short_bb,
                                is_and ? short_bb : rhs_bb);

                b->cur_bb = short_bb;
                uint32_t short_val = emit_const_i(b, IR_I32, is_and ? 0u : 1u);
                (void)emit_inst(b, IR_STORE, IR_VOID, slot, short_val, ZEUS_IR_NONE);
                (void)emit_inst(b, IR_JMP, IR_VOID, merge_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);

                b->cur_bb = rhs_bb;
                uint32_t rhs_v = lower_expr(b, e->binary.rhs);
                uint32_t rhs_cond = emit_bool_cond_typed(b, rhs_v, e->binary.rhs->type);
                (void)emit_inst(b, IR_STORE, IR_VOID, slot, rhs_cond, ZEUS_IR_NONE);
                (void)emit_inst(b, IR_JMP, IR_VOID, merge_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);

                b->cur_bb = merge_bb;
                return emit_inst(b, IR_LOAD, IR_I32, slot, ZEUS_IR_NONE, ZEUS_IR_NONE);
            }

            uint32_t lhs = lower_expr(b, e->binary.lhs);
            uint32_t rhs = lower_expr(b, e->binary.rhs);
            const ZeusType *op_ty = (e->binary.op >= BIN_EQ && e->binary.op <= BIN_GE)
                                       ? e->binary.lhs->type
                                       : e->type;
            bool saved_ovp = b->safec_cur_ovf_proven;
            b->safec_cur_ovf_proven = (e->safec_flags & SC_EXPR_OVERFLOW_PROVEN) != 0u;
            uint32_t res_v = lower_binop_value(b, e->binary.op, op_ty, lhs, rhs);
            b->safec_cur_ovf_proven = saved_ovp;
            return res_v;
        }

        case EXPR_ASSIGN: {
            /* Safe C wide local pointer assignment updates {ptr, lo, hi} together */
            if (b->safec_mode && !e->assign.is_compound &&
                e->assign.lhs->kind == EXPR_VAR && e->assign.lhs->var != NULL &&
                e->assign.lhs->var->static_global == NULL &&
                !e->assign.lhs->type->is_atomic &&
                b->local_lo_allocas != NULL && e->assign.lhs->var->id < b->local_count &&
                b->local_lo_allocas[e->assign.lhs->var->id] != ZEUS_IR_NONE) {
                const ZeusVar *lv = e->assign.lhs->var;
                uint32_t id = lv->id;
                ScWidePtr w;
                lower_wide_ptr(b, e->assign.rhs, &w);
                safec_narrow_var_bounds(b, lv, &w, e->assign.rhs->type, e->loc);
                uint32_t st_id = emit_inst(b, IR_STORE, IR_VOID, b->local_allocas[id], w.ptr, ZEUS_IR_NONE);
                if (e->assign.lhs->type->is_volatile) { b->fn->insts[st_id].is_volatile = true; }
                (void)emit_inst(b, IR_STORE, IR_VOID, b->local_lo_allocas[id], w.lo, ZEUS_IR_NONE);
                (void)emit_inst(b, IR_STORE, IR_VOID, b->local_hi_allocas[id], w.hi, ZEUS_IR_NONE);
                return w.ptr;
            }
            uint32_t addr = lower_lvalue_addr(b, e->assign.lhs);
            if (e->assign.lhs->type->is_atomic) {
                const ZeusType *lty = e->assign.lhs->type;
                if (!e->assign.is_compound) {
                    uint32_t val = lower_expr(b, e->assign.rhs);
                    emit_atomic_store_c(b, e->loc, addr, val, lty, IR_MO_SEQ_CST);
                    return val;
                }
                uint32_t rhs_v = lower_expr(b, e->assign.rhs);
                if (lty->kind == TY_PTR &&
                    (e->assign.op == BIN_ADD || e->assign.op == BIN_SUB)) {
                    return emit_atomic_rmw_c(b, addr, rhs_v, lty,
                                             e->assign.op == BIN_ADD ? IR_RMW_ADD : IR_RMW_SUB,
                                             IR_MO_SEQ_CST, true);
                }
                bool is_direct_op = (e->assign.op == BIN_ADD || e->assign.op == BIN_SUB ||
                                     e->assign.op == BIN_BITAND || e->assign.op == BIN_BITOR ||
                                     e->assign.op == BIN_BITXOR);
                if (is_direct_op && zeus_type_is_integer(lty) && lty->kind != TY_BOOL &&
                    zeus_type_is_integer(e->assign.rhs->type)) {
                    uint32_t rhs_c = emit_convert(b, rhs_v, e->assign.rhs->type, lty);
                    ZeusIrAtomicRmwOp rop = IR_RMW_ADD;
                    if (e->assign.op == BIN_SUB) { rop = IR_RMW_SUB; }
                    else if (e->assign.op == BIN_BITAND) { rop = IR_RMW_AND; }
                    else if (e->assign.op == BIN_BITOR) { rop = IR_RMW_OR; }
                    else if (e->assign.op == BIN_BITXOR) { rop = IR_RMW_XOR; }
                    return emit_atomic_rmw_c(b, addr, rhs_c, lty, rop, IR_MO_SEQ_CST, true);
                }
                return emit_atomic_compound_cas_loop(b, addr, lty, e->assign.op,
                                                     rhs_v, e->assign.rhs->type,
                                                     false, IR_MO_SEQ_CST);
            }
            if (!e->assign.is_compound && is_mem_value(e->assign.lhs->type)) {
                uint32_t src_addr = lower_expr(b, e->assign.rhs);
                emit_copy_typed(b, addr, src_addr, e->assign.lhs->type);
                return addr;
            }
            if (e->assign.is_compound && is_int128(e->assign.lhs->type)) {
                uint32_t rhs_v = lower_expr(b, e->assign.rhs);
                uint32_t rhs_c = rhs_v;
                if (e->assign.op != BIN_SHL && e->assign.op != BIN_SHR) {
                    rhs_c = emit_convert(b, rhs_v, e->assign.rhs->type, e->assign.lhs->type);
                }
                uint32_t res_c = emit_i128_binop(b, e->assign.op, e->assign.lhs->type->is_unsigned,
                                                 addr, rhs_c);
                emit_copy_mem(b, addr, res_c, 16u);
                return addr;
            }
            if (e->assign.is_compound && is_ldouble16(e->assign.lhs->type)) {
                uint32_t rhs_v = lower_expr(b, e->assign.rhs);
                uint32_t rhs_c = emit_convert(b, rhs_v, e->assign.rhs->type, e->assign.lhs->type);
                uint32_t res_c = lower_binop_value(b, e->assign.op, e->assign.lhs->type, addr, rhs_c);
                emit_copy_mem(b, addr, res_c, 16u);
                return addr;
            }
            bool is_bf = (e->assign.lhs->kind == EXPR_MEMBER &&
                          e->assign.lhs->member.field->is_bitfield);
            bool lhs_vol = (e->assign.lhs->type != NULL && e->assign.lhs->type->is_volatile) ||
                           (is_bf && e->assign.lhs->member.field->type != NULL &&
                            e->assign.lhs->member.field->type->is_volatile);
            uint32_t val = ZEUS_IR_NONE;
            if (!e->assign.is_compound) {
                val = lower_expr(b, e->assign.rhs);
            } else {
                /* C11 6.5.16.2 + 6.5.2.2p10: evaluate RHS before loading *lhs_addr so side effects
                 * inside calls on RHS (e.g. `x[0] |= foo()`) are observed by the compound load! */
                uint32_t rhs_v = lower_expr(b, e->assign.rhs);
                uint32_t old_v = is_bf ? emit_bitfield_load(b, addr, e->assign.lhs->member.field, lhs_vol)
                                       : emit_inst(b, IR_LOAD, ty, addr, ZEUS_IR_NONE, ZEUS_IR_NONE);
                if (!is_bf && lhs_vol) {
                    b->fn->insts[old_v].is_volatile = true;
                }
                if (e->assign.lhs->type->kind == TY_PTR &&
                    (e->assign.op == BIN_ADD || e->assign.op == BIN_SUB)) {
                    ZeusIrType ptr_int = b->target->ptr_size == 8u ? IR_I64 : IR_I32;
                    uint32_t scaled = rhs_v;
                    if (b->fn->insts[scaled].type != ptr_int) {
                        uint32_t sbits = zeus_ir_type_bits(b->fn->insts[scaled].type, b->target);
                        uint32_t pbits = zeus_ir_type_bits(ptr_int, b->target);
                        ZeusIrOp cop = sbits > pbits ? IR_TRUNC
                                                    : (e->assign.rhs->type->is_unsigned ? IR_ZEXT : IR_SEXT);
                        scaled = emit_inst(b, cop, ptr_int, scaled, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    }
                    uint64_t elem_sz = e->assign.lhs->type->base != NULL &&
                                               e->assign.lhs->type->base->size > 0u
                                           ? e->assign.lhs->type->base->size
                                           : 1u;
                    if (elem_sz > 1u) {
                        uint32_t sz_c = emit_const_i(b, ptr_int, elem_sz);
                        scaled = emit_inst(b, IR_MUL, ptr_int, scaled, sz_c, ZEUS_IR_NONE);
                    }
                    val = lower_binop_value(b, e->assign.op, e->assign.lhs->type, old_v, scaled);
                } else {
                    static const ZeusType k_ty_i32 = {
                        .kind = TY_INT,
                        .size = 4u,
                        .align = 4u,
                        .is_unsigned = false,
                        .is_complete = true
                    };
                    const ZeusType *lty = e->assign.lhs->type;
                    const ZeusType *rty = e->assign.rhs->type;
                    const ZeusType *plty = (zeus_type_is_integer(lty) && lty->size < 4u)
                                              ? &k_ty_i32
                                              : lty;
                    const ZeusType *prty = (zeus_type_is_integer(rty) && rty->size < 4u)
                                              ? &k_ty_i32
                                              : rty;
                    if (e->assign.op == BIN_SHL || e->assign.op == BIN_SHR) {
                        uint32_t old_c = emit_convert(b, old_v, lty, plty);
                        uint32_t rhs_c = emit_convert(b, rhs_v, rty, prty);
                        uint32_t res_c = lower_binop_value(b, e->assign.op, plty, old_c, rhs_c);
                        val = emit_convert(b, res_c, plty, lty);
                    } else {
                        /* C11 6.5.16.2p3: integer-promote narrow operands, perform compound op in
                         * usual arithmetic common type, then convert result back to LHS type. */
                        const ZeusType *op_ty = plty;
                        if (prty->kind == TY_LDOUBLE || plty->kind == TY_LDOUBLE) {
                            op_ty = prty->kind == TY_LDOUBLE ? prty : plty;
                        } else if (prty->kind == TY_DOUBLE || plty->kind == TY_DOUBLE) {
                            op_ty = prty->kind == TY_DOUBLE ? prty : plty;
                        } else if (prty->kind == TY_FLOAT || plty->kind == TY_FLOAT) {
                            op_ty = prty->kind == TY_FLOAT ? prty : plty;
                        } else if (prty->kind == TY_F16 || plty->kind == TY_F16) {
                            static const ZeusType k_ty_f32_ca = {
                                .kind = TY_FLOAT, .size = 4u, .align = 4u, .is_complete = true
                            };
                            op_ty = &k_ty_f32_ca;
                        } else if (prty->size > plty->size ||
                                   (prty->size == plty->size && prty->is_unsigned && !plty->is_unsigned)) {
                            op_ty = prty;
                        }
                        uint32_t old_c = emit_convert(b, old_v, lty, op_ty);
                        uint32_t rhs_c = emit_convert(b, rhs_v, rty, op_ty);
                        uint32_t res_c = lower_binop_value(b, e->assign.op, op_ty, old_c, rhs_c);
                        val = emit_convert(b, res_c, op_ty, lty);
                    }
                }
            }
            if (is_bf) {
                emit_bitfield_store(b, addr, e->assign.lhs->member.field, val, lhs_vol);
                return emit_bitfield_load(b, addr, e->assign.lhs->member.field, lhs_vol);
            }
            uint32_t st_id = emit_inst(b, IR_STORE, IR_VOID, addr, val, ZEUS_IR_NONE);
            if (e->assign.lhs->type->is_volatile) { b->fn->insts[st_id].is_volatile = true; }
            return val;
        }

        case EXPR_TERNARY: {
            uint32_t slot = ZEUS_IR_NONE;
            if (e->type->kind != TY_VOID) {
                slot = emit_alloca_entry(b, e->type->size, e->type->align);
            }
            uint32_t then_bb = ir_new_block(b->fn);
            uint32_t else_bb = ir_new_block(b->fn);
            uint32_t merge_bb = ir_new_block(b->fn);

            uint32_t cv = lower_expr(b, e->ternary.cond);
            uint32_t cc = emit_bool_cond_typed(b, cv, e->ternary.cond->type);
            (void)emit_inst(b, IR_BR, IR_VOID, cc, then_bb, else_bb);

            b->cur_bb = then_bb;
            uint32_t tv = lower_expr(b, e->ternary.then_expr);
            if (slot != ZEUS_IR_NONE) {
                if (is_mem_value(e->type)) {
                    emit_copy_typed(b, slot, tv, e->type);
                } else {
                    (void)emit_inst(b, IR_STORE, IR_VOID, slot, tv, ZEUS_IR_NONE);
                }
            }
            (void)emit_inst(b, IR_JMP, IR_VOID, merge_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);

            b->cur_bb = else_bb;
            uint32_t fv = lower_expr(b, e->ternary.else_expr);
            if (slot != ZEUS_IR_NONE) {
                if (is_mem_value(e->type)) {
                    emit_copy_typed(b, slot, fv, e->type);
                } else {
                    (void)emit_inst(b, IR_STORE, IR_VOID, slot, fv, ZEUS_IR_NONE);
                }
            }
            (void)emit_inst(b, IR_JMP, IR_VOID, merge_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);

            b->cur_bb = merge_bb;
            if (slot == ZEUS_IR_NONE) {
                return ZEUS_IR_NONE;
            }
            if (is_mem_value(e->type)) {
                return slot;
            }
            return emit_inst(b, IR_LOAD, ty, slot, ZEUS_IR_NONE, ZEUS_IR_NONE);
        }

        case EXPR_COMMA:
            if (safec_is_coupled_local_assign(b, e->comma.lhs, e->comma.rhs)) {
                const ZeusExpr *pa = e->comma.lhs;
                const ZeusVar *pvar = pa->assign.lhs->var;
                uint32_t pid = pvar->id;
                ScWidePtr w;
                lower_wide_ptr(b, pa->assign.rhs, &w);
                if (!w.has_bounds && !b->safec_in_unsafe_stmt) {
                    safec_fallback_wide_bounds(b, pa->assign.rhs->type != NULL ? pa->assign.rhs->type : pvar->type, &w);
                }
                uint32_t st_id = emit_inst(b, IR_STORE, IR_VOID, b->local_allocas[pid], w.ptr, ZEUS_IR_NONE);
                if (pa->assign.lhs->type->is_volatile) { b->fn->insts[st_id].is_volatile = true; }
                if (w.has_bounds) {
                    (void)emit_inst(b, IR_STORE, IR_VOID, b->local_lo_allocas[pid], w.lo, ZEUS_IR_NONE);
                    (void)emit_inst(b, IR_STORE, IR_VOID, b->local_hi_allocas[pid], w.hi, ZEUS_IR_NONE);
                }
                uint32_t rhs_v = lower_expr(b, e->comma.rhs);
                safec_narrow_var_bounds(b, pvar, &w, pa->assign.rhs->type, pa->loc);
                (void)emit_inst(b, IR_STORE, IR_VOID, b->local_lo_allocas[pid], w.lo, ZEUS_IR_NONE);
                (void)emit_inst(b, IR_STORE, IR_VOID, b->local_hi_allocas[pid], w.hi, ZEUS_IR_NONE);
                return rhs_v;
            }
            (void)lower_expr(b, e->comma.lhs);
            return lower_expr(b, e->comma.rhs);

        case EXPR_CALL: {
            /* Built-in varargs, atomic & bit-op intrinsics (fast prefix guard skips strcmps on 99.9% of calls!) */
            if (e->call.callee->kind == EXPR_FUNC_REF &&
                ((e->call.callee->func_ref->name.ptr[0] == '_' &&
                  e->call.callee->func_ref->name.ptr[1] == '_' &&
                  (e->call.callee->func_ref->name.ptr[2] == 'b' ||
                   e->call.callee->func_ref->name.ptr[2] == 'a' ||
                   e->call.callee->func_ref->name.ptr[2] == 'c' ||
                   e->call.callee->func_ref->name.ptr[2] == 'r' ||
                   e->call.callee->func_ref->name.ptr[2] == 's' ||
                   e->call.callee->func_ref->name.ptr[2] == 'u')) ||
                 (e->call.callee->func_ref->name.ptr[0] == '_' &&
                  e->call.callee->func_ref->name.ptr[1] == 'O') ||
                 (e->call.callee->func_ref->name.ptr[0] == 'a' &&
                  e->call.callee->func_ref->name.ptr[1] == 'l' &&
                  strcmp(e->call.callee->func_ref->name.ptr, "alloca") == 0))) {
                const char *cname = e->call.callee->func_ref->name.ptr;
                if (strcmp(cname, "__builtin_va_start") == 0 && e->call.arg_count >= 1u) {
                    const ZeusExpr *ap = e->call.args[0];
                    uint32_t ap_addr = (ap->type->kind == TY_PTR && ap->type->base != NULL &&
                                        ap->type->base->kind == TY_STRUCT)
                                           ? lower_expr(b, ap)
                                           : lower_lvalue_addr(b, ap);
                    (void)emit_inst(b, IR_VA_START, IR_VOID, ap_addr, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    return ZEUS_IR_NONE;
                }
                if (strcmp(cname, "__builtin_va_end") == 0) {
                    if (e->call.arg_count >= 1u) {
                        (void)lower_expr(b, e->call.args[0]);
                    }
                    return ZEUS_IR_NONE;
                }
                if (strcmp(cname, "__builtin_va_copy") == 0 && e->call.arg_count >= 2u) {
                    const ZeusExpr *dst = e->call.args[0];
                    const ZeusExpr *src = e->call.args[1];
                    bool dst_is_tag_ptr = (dst->type->kind == TY_PTR && dst->type->base != NULL &&
                                           dst->type->base->kind == TY_STRUCT);
                    bool src_is_tag_ptr = (src->type->kind == TY_PTR && src->type->base != NULL &&
                                           src->type->base->kind == TY_STRUCT);
                    if (dst->type->kind == TY_ARRAY || dst_is_tag_ptr) {
                        uint64_t sz = dst_is_tag_ptr ? dst->type->base->size : dst->type->size;
                        uint32_t dp = dst_is_tag_ptr ? lower_expr(b, dst) : lower_lvalue_addr(b, dst);
                        uint32_t sp = src_is_tag_ptr ? lower_expr(b, src) : lower_lvalue_addr(b, src);
                        emit_copy_mem(b, dp, sp, sz);
                    } else if (zeus_type_is_aggregate(dst->type)) {
                        uint32_t dst_addr = lower_lvalue_addr(b, dst);
                        uint32_t src_val = lower_expr(b, src);
                        emit_copy_mem(b, dst_addr, src_val, dst->type->size);
                    } else {
                        uint32_t dst_addr = lower_lvalue_addr(b, dst);
                        uint32_t src_val = lower_expr(b, src);
                        (void)emit_inst(b, IR_STORE, IR_VOID, dst_addr, src_val, ZEUS_IR_NONE);
                    }
                    return ZEUS_IR_NONE;
                }
                if (strcmp(cname, "__atomic_load") == 0 && e->call.arg_count >= 2u) {
                    uint32_t ptr = lower_expr(b, e->call.args[0]);
                    uint32_t ret_ptr = lower_expr(b, e->call.args[1]);
                    ZeusIrMemOrder ord = eval_mem_order(
                        b, e->call.arg_count >= 3u ? e->call.args[2] : NULL, IR_MO_SEQ_CST);
                    const ZeusType *elem_ty = (e->call.args[0]->type != NULL &&
                                              e->call.args[0]->type->kind == TY_PTR &&
                                              e->call.args[0]->type->base != NULL)
                                                 ? e->call.args[0]->type->base
                                                 : NULL;
                    if (elem_ty != NULL) {
                        uint32_t lv = emit_atomic_load_c(b, e->loc, ptr, elem_ty, ord);
                        if (is_mem_value(elem_ty)) {
                            emit_copy_mem(b, ret_ptr, lv, elem_ty->size);
                        } else {
                            (void)emit_inst(b, IR_STORE, IR_VOID, ret_ptr, lv, ZEUS_IR_NONE);
                        }
                    }
                    return ZEUS_IR_NONE;
                }
                if (strcmp(cname, "__atomic_store") == 0 && e->call.arg_count >= 2u) {
                    uint32_t ptr = lower_expr(b, e->call.args[0]);
                    uint32_t val_ptr = lower_expr(b, e->call.args[1]);
                    ZeusIrMemOrder ord = eval_mem_order(
                        b, e->call.arg_count >= 3u ? e->call.args[2] : NULL, IR_MO_SEQ_CST);
                    const ZeusType *elem_ty = (e->call.args[0]->type != NULL &&
                                              e->call.args[0]->type->kind == TY_PTR &&
                                              e->call.args[0]->type->base != NULL)
                                                 ? e->call.args[0]->type->base
                                                 : NULL;
                    if (elem_ty != NULL) {
                        uint32_t val = is_mem_value(elem_ty)
                                           ? val_ptr
                                           : emit_inst(b, IR_LOAD, ast_type_to_ir(elem_ty),
                                                       val_ptr, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        emit_atomic_store_c(b, e->loc, ptr, val, elem_ty, ord);
                    }
                    return ZEUS_IR_NONE;
                }
                if (strcmp(cname, "__atomic_exchange") == 0 && e->call.arg_count >= 3u) {
                    uint32_t ptr = lower_expr(b, e->call.args[0]);
                    uint32_t val_ptr = lower_expr(b, e->call.args[1]);
                    uint32_t ret_ptr = lower_expr(b, e->call.args[2]);
                    ZeusIrMemOrder ord = eval_mem_order(
                        b, e->call.arg_count >= 4u ? e->call.args[3] : NULL, IR_MO_SEQ_CST);
                    const ZeusType *elem_ty = (e->call.args[0]->type != NULL &&
                                              e->call.args[0]->type->kind == TY_PTR &&
                                              e->call.args[0]->type->base != NULL)
                                                 ? e->call.args[0]->type->base
                                                 : NULL;
                    if (elem_ty != NULL) {
                        uint32_t val = is_mem_value(elem_ty)
                                           ? val_ptr
                                           : emit_inst(b, IR_LOAD, ast_type_to_ir(elem_ty),
                                                       val_ptr, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t old = emit_atomic_xchg_c(b, e->loc, ptr, val, elem_ty, ord);
                        if (is_mem_value(elem_ty)) {
                            emit_copy_mem(b, ret_ptr, old, elem_ty->size);
                        } else {
                            (void)emit_inst(b, IR_STORE, IR_VOID, ret_ptr, old, ZEUS_IR_NONE);
                        }
                    }
                    return ZEUS_IR_NONE;
                }
                if (strcmp(cname, "__atomic_compare_exchange") == 0 && e->call.arg_count >= 3u) {
                    uint32_t ptr = lower_expr(b, e->call.args[0]);
                    uint32_t exp_ptr = lower_expr(b, e->call.args[1]);
                    uint32_t des_ptr = lower_expr(b, e->call.args[2]);
                    if (e->call.arg_count >= 4u) { (void)lower_expr(b, e->call.args[3]); }
                    ZeusIrMemOrder ord = eval_mem_order(
                        b, e->call.arg_count >= 5u ? e->call.args[4] : NULL, IR_MO_SEQ_CST);
                    if (e->call.arg_count >= 6u) { (void)eval_mem_order(b, e->call.args[5], IR_MO_SEQ_CST); }
                    const ZeusType *elem_ty = (e->call.args[0]->type != NULL &&
                                              e->call.args[0]->type->kind == TY_PTR &&
                                              e->call.args[0]->type->base != NULL)
                                                 ? e->call.args[0]->type->base
                                                 : NULL;
                    if (elem_ty == NULL) { return emit_const_i(b, IR_I8, 0u); }
                    uint32_t desired = is_mem_value(elem_ty)
                                           ? des_ptr
                                           : emit_inst(b, IR_LOAD, ast_type_to_ir(elem_ty),
                                                       des_ptr, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    return emit_atomic_cas_c(b, e->loc, ptr, exp_ptr, desired, elem_ty, ord);
                }
                if ((strcmp(cname, "__atomic_load_n") == 0 ||
                     strcmp(cname, "__c11_atomic_load") == 0) && e->call.arg_count >= 1u) {
                    uint32_t ptr = lower_expr(b, e->call.args[0]);
                    ZeusIrMemOrder ord = eval_mem_order(
                        b, e->call.arg_count >= 2u ? e->call.args[1] : NULL, IR_MO_SEQ_CST);
                    const ZeusType *elem_ty = (e->call.args[0]->type != NULL &&
                                              e->call.args[0]->type->kind == TY_PTR &&
                                              e->call.args[0]->type->base != NULL)
                                                 ? e->call.args[0]->type->base
                                                 : e->type;
                    return emit_atomic_load_c(b, e->loc, ptr, elem_ty, ord);
                }
                if (strcmp(cname, "__c11_atomic_init") == 0 && e->call.arg_count >= 2u) {
                    uint32_t ptr = lower_expr(b, e->call.args[0]);
                    uint32_t val = lower_expr(b, e->call.args[1]);
                    const ZeusType *elem_ty = (e->call.args[0]->type != NULL &&
                                              e->call.args[0]->type->kind == TY_PTR &&
                                              e->call.args[0]->type->base != NULL)
                                                 ? e->call.args[0]->type->base
                                                 : e->call.args[1]->type;
                    if (is_mem_value(elem_ty)) {
                        emit_copy_mem(b, ptr, val, elem_ty->size);
                    } else {
                        (void)emit_inst(b, IR_STORE, IR_VOID, ptr, val, ZEUS_IR_NONE);
                    }
                    return ZEUS_IR_NONE;
                }
                if ((strcmp(cname, "__atomic_store_n") == 0 ||
                     strcmp(cname, "__c11_atomic_store") == 0) && e->call.arg_count >= 2u) {
                    uint32_t ptr = lower_expr(b, e->call.args[0]);
                    uint32_t val = lower_expr(b, e->call.args[1]);
                    ZeusIrMemOrder ord = eval_mem_order(
                        b, e->call.arg_count >= 3u ? e->call.args[2] : NULL, IR_MO_SEQ_CST);
                    const ZeusType *elem_ty = (e->call.args[0]->type != NULL &&
                                              e->call.args[0]->type->kind == TY_PTR &&
                                              e->call.args[0]->type->base != NULL)
                                                 ? e->call.args[0]->type->base
                                                 : e->call.args[1]->type;
                    emit_atomic_store_c(b, e->loc, ptr, val, elem_ty, ord);
                    return ZEUS_IR_NONE;
                }
                if ((strcmp(cname, "__atomic_exchange_n") == 0 ||
                     strcmp(cname, "__c11_atomic_exchange") == 0 ||
                     strcmp(cname, "__sync_lock_test_and_set") == 0) && e->call.arg_count >= 2u) {
                    uint32_t ptr = lower_expr(b, e->call.args[0]);
                    uint32_t val = lower_expr(b, e->call.args[1]);
                    ZeusIrMemOrder ord = eval_mem_order(
                        b, e->call.arg_count >= 3u ? e->call.args[2] : NULL, IR_MO_SEQ_CST);
                    const ZeusType *elem_ty = (e->call.args[0]->type != NULL &&
                                              e->call.args[0]->type->kind == TY_PTR &&
                                              e->call.args[0]->type->base != NULL)
                                                 ? e->call.args[0]->type->base
                                                 : e->type;
                    return emit_atomic_xchg_c(b, e->loc, ptr, val, elem_ty, ord);
                }
                if ((strcmp(cname, "__atomic_fetch_nand") == 0 ||
                     strcmp(cname, "__atomic_nand_fetch") == 0 ||
                     strcmp(cname, "__c11_atomic_fetch_nand") == 0 ||
                     strcmp(cname, "__sync_fetch_and_nand") == 0 ||
                     strcmp(cname, "__sync_nand_and_fetch") == 0) && e->call.arg_count >= 2u) {
                    uint32_t ptr = lower_expr(b, e->call.args[0]);
                    uint32_t val = lower_expr(b, e->call.args[1]);
                    ZeusIrMemOrder ord = eval_mem_order(
                        b, e->call.arg_count >= 3u ? e->call.args[2] : NULL, IR_MO_SEQ_CST);
                    bool ret_new = (strcmp(cname, "__atomic_nand_fetch") == 0 ||
                                    strcmp(cname, "__sync_nand_and_fetch") == 0);
                    const ZeusType *elem_ty = (e->call.args[0]->type != NULL &&
                                              e->call.args[0]->type->kind == TY_PTR &&
                                              e->call.args[0]->type->base != NULL)
                                                 ? e->call.args[0]->type->base
                                                 : e->type;
                    return emit_atomic_nand_cas_loop(b, ptr, val, elem_ty, ord, ret_new);
                }
                if ((strcmp(cname, "__atomic_fetch_add") == 0 ||
                     strcmp(cname, "__atomic_fetch_sub") == 0 ||
                     strcmp(cname, "__atomic_fetch_and") == 0 ||
                     strcmp(cname, "__atomic_fetch_or") == 0 ||
                     strcmp(cname, "__atomic_fetch_xor") == 0 ||
                     strcmp(cname, "__atomic_add_fetch") == 0 ||
                     strcmp(cname, "__atomic_sub_fetch") == 0 ||
                     strcmp(cname, "__atomic_and_fetch") == 0 ||
                     strcmp(cname, "__atomic_or_fetch") == 0 ||
                     strcmp(cname, "__atomic_xor_fetch") == 0 ||
                     strcmp(cname, "__c11_atomic_fetch_add") == 0 ||
                     strcmp(cname, "__c11_atomic_fetch_sub") == 0 ||
                     strcmp(cname, "__c11_atomic_fetch_and") == 0 ||
                     strcmp(cname, "__c11_atomic_fetch_or") == 0 ||
                     strcmp(cname, "__c11_atomic_fetch_xor") == 0 ||
                     strcmp(cname, "__sync_fetch_and_add") == 0 ||
                     strcmp(cname, "__sync_fetch_and_sub") == 0 ||
                     strcmp(cname, "__sync_fetch_and_and") == 0 ||
                     strcmp(cname, "__sync_fetch_and_or") == 0 ||
                     strcmp(cname, "__sync_fetch_and_xor") == 0 ||
                     strcmp(cname, "__sync_add_and_fetch") == 0 ||
                     strcmp(cname, "__sync_sub_and_fetch") == 0 ||
                     strcmp(cname, "__sync_and_and_fetch") == 0 ||
                     strcmp(cname, "__sync_or_and_fetch") == 0 ||
                     strcmp(cname, "__sync_xor_and_fetch") == 0) && e->call.arg_count >= 2u) {
                    uint32_t ptr = lower_expr(b, e->call.args[0]);
                    uint32_t val = lower_expr(b, e->call.args[1]);
                    ZeusIrMemOrder ord = eval_mem_order(
                        b, e->call.arg_count >= 3u ? e->call.args[2] : NULL, IR_MO_SEQ_CST);
                    ZeusIrAtomicRmwOp rop = IR_RMW_ADD;
                    bool ret_new = ((strncmp(cname, "__sync_", 7u) == 0 &&
                                     strncmp(cname, "__sync_fetch_", 13u) != 0) ||
                                    (strncmp(cname, "__atomic_", 9u) == 0 &&
                                     strncmp(cname, "__atomic_fetch_", 15u) != 0));
                    if (strstr(cname, "sub") != NULL) { rop = IR_RMW_SUB; }
                    else if (strstr(cname, "xor") != NULL) { rop = IR_RMW_XOR; }
                    else if (strcmp(cname, "__atomic_fetch_and") == 0 ||
                             strcmp(cname, "__atomic_and_fetch") == 0 ||
                             strcmp(cname, "__c11_atomic_fetch_and") == 0 ||
                             strcmp(cname, "__sync_fetch_and_and") == 0 ||
                             strcmp(cname, "__sync_and_and_fetch") == 0) {
                        rop = IR_RMW_AND;
                    } else if (strstr(cname, "or") != NULL) {
                        rop = IR_RMW_OR;
                    }
                    const ZeusType *elem_ty = (e->call.args[0]->type != NULL &&
                                              e->call.args[0]->type->kind == TY_PTR &&
                                              e->call.args[0]->type->base != NULL)
                                                 ? e->call.args[0]->type->base
                                                 : e->type;
                    return emit_atomic_rmw_c(b, ptr, val, elem_ty, rop, ord, ret_new);
                }
                if ((strcmp(cname, "__atomic_compare_exchange_n") == 0 ||
                     strcmp(cname, "__c11_atomic_compare_exchange_strong") == 0 ||
                     strcmp(cname, "__c11_atomic_compare_exchange_weak") == 0) &&
                    e->call.arg_count >= 3u) {
                    uint32_t ptr = lower_expr(b, e->call.args[0]);
                    uint32_t exp_ptr = lower_expr(b, e->call.args[1]);
                    uint32_t desired = lower_expr(b, e->call.args[2]);
                    ZeusIrMemOrder ord = IR_MO_SEQ_CST;
                    if (strcmp(cname, "__atomic_compare_exchange_n") == 0) {
                        if (e->call.arg_count >= 4u) { (void)lower_expr(b, e->call.args[3]); }
                        ord = eval_mem_order(b, e->call.arg_count >= 5u ? e->call.args[4] : NULL, IR_MO_SEQ_CST);
                        if (e->call.arg_count >= 6u) { (void)eval_mem_order(b, e->call.args[5], IR_MO_SEQ_CST); }
                    } else {
                        ord = eval_mem_order(b, e->call.arg_count >= 4u ? e->call.args[3] : NULL, IR_MO_SEQ_CST);
                        if (e->call.arg_count >= 5u) { (void)eval_mem_order(b, e->call.args[4], IR_MO_SEQ_CST); }
                    }
                    const ZeusType *elem_ty = (e->call.args[0]->type != NULL &&
                                              e->call.args[0]->type->kind == TY_PTR &&
                                              e->call.args[0]->type->base != NULL)
                                                 ? e->call.args[0]->type->base
                                                 : e->call.args[2]->type;
                    return emit_atomic_cas_c(b, e->loc, ptr, exp_ptr, desired, elem_ty, ord);
                }
                if ((strcmp(cname, "__c11_atomic_is_lock_free") == 0 ||
                     strcmp(cname, "__atomic_is_lock_free") == 0 ||
                     strcmp(cname, "__atomic_always_lock_free") == 0) &&
                    e->call.arg_count >= 1u) {
                    int64_t sz = 0;
                    bool is_lf = false;
                    bool has_16b = (b->target->ptr_size == 8u);
                    if (zeus_eval_const_int(e->call.args[0], NULL, &sz)) {
                        is_lf = (sz == 1 || sz == 2 || sz == 4 || sz == 8 ||
                                 (has_16b && sz == 16));
                    } else {
                        uint32_t sv = lower_expr(b, e->call.args[0]);
                        uint32_t c1 = emit_icmp(b, IR_CMP_EQ, sv, emit_const_i(b, b->fn->insts[sv].type, 1u));
                        uint32_t c2 = emit_icmp(b, IR_CMP_EQ, sv, emit_const_i(b, b->fn->insts[sv].type, 2u));
                        uint32_t c4 = emit_icmp(b, IR_CMP_EQ, sv, emit_const_i(b, b->fn->insts[sv].type, 4u));
                        uint32_t c8 = emit_icmp(b, IR_CMP_EQ, sv, emit_const_i(b, b->fn->insts[sv].type, 8u));
                        uint32_t o12 = emit_inst(b, IR_OR, IR_I32, c1, c2, ZEUS_IR_NONE);
                        uint32_t o48 = emit_inst(b, IR_OR, IR_I32, c4, c8, ZEUS_IR_NONE);
                        uint32_t oall = emit_inst(b, IR_OR, IR_I32, o12, o48, ZEUS_IR_NONE);
                        if (has_16b) {
                            uint32_t c16 = emit_icmp(b, IR_CMP_EQ, sv, emit_const_i(b, b->fn->insts[sv].type, 16u));
                            oall = emit_inst(b, IR_OR, IR_I32, oall, c16, ZEUS_IR_NONE);
                        }
                        return emit_inst(b, IR_TRUNC, IR_I8, oall, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    }
                    return emit_const_i(b, IR_I8, is_lf ? 1u : 0u);
                }
                if (strcmp(cname, "__atomic_test_and_set") == 0 && e->call.arg_count >= 1u) {
                    uint32_t ptr = lower_expr(b, e->call.args[0]);
                    ZeusIrMemOrder ord = eval_mem_order(
                        b, e->call.arg_count >= 2u ? e->call.args[1] : NULL, IR_MO_SEQ_CST);
                    uint32_t one = emit_const_i(b, IR_I8, 1u);
                    uint32_t old = emit_inst(b, IR_ATOMIC_RMW, IR_I8, ptr, one, ZEUS_IR_NONE);
                    b->fn->insts[old].cmp = (uint8_t)IR_RMW_XCHG;
                    b->fn->insts[old].imm_u64 = (uint64_t)ord;
                    uint32_t nz = emit_icmp(b, IR_CMP_NE, old, emit_const_i(b, IR_I8, 0u));
                    return emit_inst(b, IR_TRUNC, IR_I8, nz, ZEUS_IR_NONE, ZEUS_IR_NONE);
                }
                if ((strcmp(cname, "__atomic_clear") == 0 ||
                     strcmp(cname, "__sync_lock_release") == 0) && e->call.arg_count >= 1u) {
                    uint32_t ptr = lower_expr(b, e->call.args[0]);
                    ZeusIrMemOrder ord = eval_mem_order(
                        b, e->call.arg_count >= 2u ? e->call.args[1] : NULL, IR_MO_RELEASE);
                    if (strcmp(cname, "__atomic_clear") == 0) {
                        uint32_t st = emit_inst(b, IR_ATOMIC_STORE, IR_VOID, ptr,
                                                emit_const_i(b, IR_I8, 0u), ZEUS_IR_NONE);
                        b->fn->insts[st].cmp = (uint8_t)ord;
                    } else {
                        const ZeusType *elem_ty = (e->call.args[0]->type != NULL &&
                                                  e->call.args[0]->type->kind == TY_PTR &&
                                                  e->call.args[0]->type->base != NULL)
                                                     ? e->call.args[0]->type->base
                                                     : NULL;
                        ZeusIrType ity = elem_ty != NULL ? ast_type_to_ir(elem_ty) : IR_I8;
                        uint32_t st = emit_inst(b, IR_ATOMIC_STORE, IR_VOID, ptr,
                                                emit_const_i(b, ity, 0u), ZEUS_IR_NONE);
                        b->fn->insts[st].cmp = (uint8_t)ord;
                    }
                    return ZEUS_IR_NONE;
                }
                if ((strcmp(cname, "__sync_val_compare_and_swap") == 0 ||
                     strcmp(cname, "__sync_bool_compare_and_swap") == 0) &&
                    e->call.arg_count >= 3u) {
                    uint32_t ptr = lower_expr(b, e->call.args[0]);
                    uint32_t oldv = lower_expr(b, e->call.args[1]);
                    uint32_t newv = lower_expr(b, e->call.args[2]);
                    const ZeusType *ety = (e->call.args[0]->type != NULL &&
                                           e->call.args[0]->type->kind == TY_PTR)
                                              ? e->call.args[0]->type->base
                                              : e->call.args[1]->type;
                    if (ety != NULL && is_mem_value(ety) && ety->size == 16u) {
                        uint32_t exp_slot = emit_alloca_entry(b, 16u, 16u);
                        emit_copy_mem(b, exp_slot, oldv, 16u);
                        uint32_t ok_b = emit_atomic_cas_c(b, e->loc, ptr, exp_slot, newv, ety, IR_MO_SEQ_CST);
                        if (strcmp(cname, "__sync_val_compare_and_swap") == 0) {
                            return exp_slot;
                        }
                        return ok_b;
                    }
                    ZeusIrType elem_ty = b->fn->insts[oldv].type;
                    uint32_t res = emit_inst(b, IR_CAS, elem_ty, ptr, oldv, newv);
                    b->fn->insts[res].cmp = (uint8_t)IR_MO_SEQ_CST;
                    if (strcmp(cname, "__sync_val_compare_and_swap") == 0) {
                        return res;
                    }
                    uint32_t eq = emit_icmp(b, IR_CMP_EQ, res, oldv);
                    return emit_inst(b, IR_TRUNC, IR_I8, eq, ZEUS_IR_NONE, ZEUS_IR_NONE);
                }
                if ((strcmp(cname, "__builtin_add_overflow") == 0 ||
                     strcmp(cname, "__builtin_sub_overflow") == 0 ||
                     strcmp(cname, "__builtin_mul_overflow") == 0 ||
                     strcmp(cname, "__builtin_add_overflow_p") == 0 ||
                     strcmp(cname, "__builtin_sub_overflow_p") == 0 ||
                     strcmp(cname, "__builtin_mul_overflow_p") == 0 ||
                     strcmp(cname, "__builtin_sadd_overflow") == 0 ||
                     strcmp(cname, "__builtin_saddl_overflow") == 0 ||
                     strcmp(cname, "__builtin_saddll_overflow") == 0 ||
                     strcmp(cname, "__builtin_uadd_overflow") == 0 ||
                     strcmp(cname, "__builtin_uaddl_overflow") == 0 ||
                     strcmp(cname, "__builtin_uaddll_overflow") == 0 ||
                     strcmp(cname, "__builtin_ssub_overflow") == 0 ||
                     strcmp(cname, "__builtin_ssubl_overflow") == 0 ||
                     strcmp(cname, "__builtin_ssubll_overflow") == 0 ||
                     strcmp(cname, "__builtin_usub_overflow") == 0 ||
                     strcmp(cname, "__builtin_usubl_overflow") == 0 ||
                     strcmp(cname, "__builtin_usubll_overflow") == 0 ||
                     strcmp(cname, "__builtin_smul_overflow") == 0 ||
                     strcmp(cname, "__builtin_smull_overflow") == 0 ||
                     strcmp(cname, "__builtin_smulll_overflow") == 0 ||
                     strcmp(cname, "__builtin_umul_overflow") == 0 ||
                     strcmp(cname, "__builtin_umull_overflow") == 0 ||
                     strcmp(cname, "__builtin_umulll_overflow") == 0) &&
                    e->call.arg_count == 3u) {
                    bool is_ov_p = (strstr(cname, "_overflow_p") != NULL);
                    const ZeusType *ta = e->call.args[0]->type;
                    const ZeusType *tb = e->call.args[1]->type;
                    const ZeusType *tp = e->call.args[2]->type;
                    const ZeusType *tr = is_ov_p
                                             ? tp
                                             : ((tp != NULL && tp->kind == TY_PTR) ? tp->base : NULL);
                    if (ta == NULL || tb == NULL || tr == NULL ||
                        !zeus_type_is_integer(ta) || !zeus_type_is_integer(tb) ||
                        !zeus_type_is_integer(tr) ||
                        ta->kind == TY_INT128 || ta->kind == TY_UINT128 ||
                        tb->kind == TY_INT128 || tb->kind == TY_UINT128 ||
                        tr->kind == TY_INT128 || tr->kind == TY_UINT128) {
                        return emit_const_i(b, IR_I8, 0u);
                    }
                    uint32_t va = lower_expr(b, e->call.args[0]);
                    uint32_t vb = lower_expr(b, e->call.args[1]);
                    uint32_t res_ptr = is_ov_p ? ZEUS_IR_NONE : lower_expr(b, e->call.args[2]);
                    /* Promote operands to exact signed 128-bit (lo: i64, hi: i64) */
                    uint32_t a_lo = va;
                    if (b->fn->insts[a_lo].type != IR_I64) {
                        a_lo = emit_inst(b, ta->is_unsigned ? IR_ZEXT : IR_SEXT,
                                         IR_I64, a_lo, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    }
                    uint32_t a_hi = ta->is_unsigned
                        ? emit_const_i(b, IR_I64, 0u)
                        : emit_inst(b, IR_ASHR, IR_I64, a_lo, emit_const_i(b, IR_I64, 63u), ZEUS_IR_NONE);
                    uint32_t b_lo = vb;
                    if (b->fn->insts[b_lo].type != IR_I64) {
                        b_lo = emit_inst(b, tb->is_unsigned ? IR_ZEXT : IR_SEXT,
                                         IR_I64, b_lo, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    }
                    uint32_t b_hi = tb->is_unsigned
                        ? emit_const_i(b, IR_I64, 0u)
                        : emit_inst(b, IR_ASHR, IR_I64, b_lo, emit_const_i(b, IR_I64, 63u), ZEUS_IR_NONE);

                    uint32_t r_lo = ZEUS_IR_NONE;
                    uint32_t r_hi = ZEUS_IR_NONE;
                    if (strstr(cname, "add") != NULL) {
                        r_lo = emit_inst(b, IR_ADD, IR_I64, a_lo, b_lo, ZEUS_IR_NONE);
                        uint32_t c32 = emit_icmp(b, IR_CMP_ULT, r_lo, a_lo);
                        uint32_t c64 = emit_inst(b, IR_ZEXT, IR_I64, c32, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t h0 = emit_inst(b, IR_ADD, IR_I64, a_hi, b_hi, ZEUS_IR_NONE);
                        r_hi = emit_inst(b, IR_ADD, IR_I64, h0, c64, ZEUS_IR_NONE);
                    } else if (strstr(cname, "sub") != NULL) {
                        r_lo = emit_inst(b, IR_SUB, IR_I64, a_lo, b_lo, ZEUS_IR_NONE);
                        uint32_t br32 = emit_icmp(b, IR_CMP_ULT, a_lo, b_lo);
                        uint32_t br64 = emit_inst(b, IR_ZEXT, IR_I64, br32, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t h0 = emit_inst(b, IR_SUB, IR_I64, a_hi, b_hi, ZEUS_IR_NONE);
                        r_hi = emit_inst(b, IR_SUB, IR_I64, h0, br64, ZEUS_IR_NONE);
                    } else {
                        /* Exact 128-bit product via 32x32->64 unsigned split + signed adjustment */
                        uint32_t mask32 = emit_const_i(b, IR_I64, 0xffffffffULL);
                        uint32_t sh32 = emit_const_i(b, IR_I64, 32u);
                        uint32_t a0 = emit_inst(b, IR_AND, IR_I64, a_lo, mask32, ZEUS_IR_NONE);
                        uint32_t a1 = emit_inst(b, IR_LSHR, IR_I64, a_lo, sh32, ZEUS_IR_NONE);
                        uint32_t b0 = emit_inst(b, IR_AND, IR_I64, b_lo, mask32, ZEUS_IR_NONE);
                        uint32_t b1 = emit_inst(b, IR_LSHR, IR_I64, b_lo, sh32, ZEUS_IR_NONE);
                        uint32_t p00 = emit_inst(b, IR_MUL, IR_I64, a0, b0, ZEUS_IR_NONE);
                        uint32_t p01 = emit_inst(b, IR_MUL, IR_I64, a0, b1, ZEUS_IR_NONE);
                        uint32_t p10 = emit_inst(b, IR_MUL, IR_I64, a1, b0, ZEUS_IR_NONE);
                        uint32_t p11 = emit_inst(b, IR_MUL, IR_I64, a1, b1, ZEUS_IR_NONE);
                        uint32_t mid0 = emit_inst(b, IR_LSHR, IR_I64, p00, sh32, ZEUS_IR_NONE);
                        uint32_t p01_lo = emit_inst(b, IR_AND, IR_I64, p01, mask32, ZEUS_IR_NONE);
                        uint32_t p10_lo = emit_inst(b, IR_AND, IR_I64, p10, mask32, ZEUS_IR_NONE);
                        uint32_t mid1 = emit_inst(b, IR_ADD, IR_I64, mid0, p01_lo, ZEUS_IR_NONE);
                        uint32_t mid = emit_inst(b, IR_ADD, IR_I64, mid1, p10_lo, ZEUS_IR_NONE);
                        uint32_t p01_hi = emit_inst(b, IR_LSHR, IR_I64, p01, sh32, ZEUS_IR_NONE);
                        uint32_t p10_hi = emit_inst(b, IR_LSHR, IR_I64, p10, sh32, ZEUS_IR_NONE);
                        uint32_t mid_hi = emit_inst(b, IR_LSHR, IR_I64, mid, sh32, ZEUS_IR_NONE);
                        uint32_t hi0 = emit_inst(b, IR_ADD, IR_I64, p11, p01_hi, ZEUS_IR_NONE);
                        uint32_t hi1 = emit_inst(b, IR_ADD, IR_I64, hi0, p10_hi, ZEUS_IR_NONE);
                        uint32_t p_hi_u = emit_inst(b, IR_ADD, IR_I64, hi1, mid_hi, ZEUS_IR_NONE);
                        uint32_t adj_a = emit_inst(b, IR_AND, IR_I64, a_hi, b_lo, ZEUS_IR_NONE);
                        uint32_t adj_b = emit_inst(b, IR_AND, IR_I64, b_hi, a_lo, ZEUS_IR_NONE);
                        uint32_t hi_s0 = emit_inst(b, IR_SUB, IR_I64, p_hi_u, adj_a, ZEUS_IR_NONE);
                        r_hi = emit_inst(b, IR_SUB, IR_I64, hi_s0, adj_b, ZEUS_IR_NONE);
                        r_lo = emit_inst(b, IR_MUL, IR_I64, a_lo, b_lo, ZEUS_IR_NONE);
                    }

                    /* Store wrapped value into *res_ptr (skipped for *_overflow_p) */
                    ZeusIrType rty = ast_type_to_ir(tr);
                    uint32_t store_val = r_lo;
                    if (tr->kind == TY_BOOL) {
                        uint32_t bit0 = emit_inst(b, IR_AND, IR_I64, r_lo, emit_const_i(b, IR_I64, 1u), ZEUS_IR_NONE);
                        store_val = emit_inst(b, IR_TRUNC, IR_I8, bit0, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    } else if (rty != IR_I64) {
                        store_val = emit_inst(b, IR_TRUNC, rty, r_lo, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    }
                    if (!is_ov_p) {
                        (void)emit_inst(b, IR_STORE, IR_VOID, res_ptr, store_val, ZEUS_IR_NONE);
                    }

                    /* Range check against destination type tr */
                    uint32_t zero64 = emit_const_i(b, IR_I64, 0u);
                    uint32_t ov32 = ZEUS_IR_NONE;
                    if (tr->kind == TY_BOOL) {
                        uint32_t hi_nz = emit_icmp(b, IR_CMP_NE, r_hi, zero64);
                        uint32_t lo_gt = emit_icmp(b, IR_CMP_UGT, r_lo, emit_const_i(b, IR_I64, 1u));
                        ov32 = emit_inst(b, IR_OR, IR_I32, hi_nz, lo_gt, ZEUS_IR_NONE);
                    } else if (tr->is_unsigned) {
                        uint32_t hi_nz = emit_icmp(b, IR_CMP_NE, r_hi, zero64);
                        if (tr->size >= 8u) {
                            ov32 = hi_nz;
                        } else {
                            uint64_t max_u = (UINT64_C(1) << (tr->size * 8u)) - 1u;
                            uint32_t lo_gt = emit_icmp(b, IR_CMP_UGT, r_lo, emit_const_i(b, IR_I64, max_u));
                            ov32 = emit_inst(b, IR_OR, IR_I32, hi_nz, lo_gt, ZEUS_IR_NONE);
                        }
                    } else {
                        uint32_t sext_lo = r_lo;
                        if (rty != IR_I64) {
                            sext_lo = emit_inst(b, IR_SEXT, IR_I64, store_val, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        }
                        uint32_t exp_hi = emit_inst(b, IR_ASHR, IR_I64, sext_lo, emit_const_i(b, IR_I64, 63u), ZEUS_IR_NONE);
                        uint32_t hi_bad = emit_icmp(b, IR_CMP_NE, r_hi, exp_hi);
                        if (rty != IR_I64) {
                            uint32_t lo_bad = emit_icmp(b, IR_CMP_NE, r_lo, sext_lo);
                            ov32 = emit_inst(b, IR_OR, IR_I32, hi_bad, lo_bad, ZEUS_IR_NONE);
                        } else {
                            ov32 = hi_bad;
                        }
                    }
                    return emit_inst(b, IR_TRUNC, IR_I8, ov32, ZEUS_IR_NONE, ZEUS_IR_NONE);
                }
                if (strcmp(cname, "__atomic_thread_fence") == 0 ||
                    strcmp(cname, "__atomic_signal_fence") == 0 ||
                    strcmp(cname, "__sync_synchronize") == 0) {
                    ZeusIrMemOrder ord = eval_mem_order(
                        b, e->call.arg_count >= 1u ? e->call.args[0] : NULL, IR_MO_SEQ_CST);
                    uint32_t fid = emit_inst(b, IR_FENCE, IR_VOID, ZEUS_IR_NONE, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    b->fn->insts[fid].cmp = (uint8_t)ord;
                    b->fn->insts[fid].imm_u64 = (strcmp(cname, "__atomic_signal_fence") == 0) ? 1u : 0u;
                    return ZEUS_IR_NONE;
                }
                if (strcmp(cname, "__builtin_unreachable") == 0 ||
                    strcmp(cname, "__builtin_trap") == 0) {
                    if (!ir_block_terminated(b->fn, b->cur_bb)) {
                        if (cname[10] == 'u' && (b->ubsan_flags & ZEUS_UBSAN_UNREACHABLE) != 0u) {
                            if ((b->ubsan_flags & ZEUS_UBSAN_TRAP_ONLY) == 0u) {
                                emit_ubsan_call_only(b, e->loc, "execution reached an unreachable program point");
                            }
                            (void)emit_inst(b, IR_TRAP, IR_VOID, ZEUS_IR_NONE, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        } else {
                            (void)emit_inst(b, IR_UNREACHABLE, IR_VOID, ZEUS_IR_NONE, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        }
                    }
                    b->cur_bb = ir_new_block(b->fn);
                    return ZEUS_IR_NONE;
                }
                if (strcmp(cname, "__builtin_frame_address") == 0 ||
                    strcmp(cname, "__builtin_sponentry") == 0) {
                    if (e->call.arg_count >= 1u) { (void)lower_expr(b, e->call.args[0]); }
                    uint32_t fid = emit_inst(b, IR_FRAME_ADDR, IR_PTR, ZEUS_IR_NONE, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    if (cname[10] == 's') { /* __builtin_sponentry */
                        b->fn->insts[fid].imm_u64 = 1u;
                    }
                    return fid;
                }
                if ((strcmp(cname, "__builtin_alloca") == 0 ||
                     strcmp(cname, "__alloca") == 0 ||
                     strcmp(cname, "alloca") == 0) &&
                    e->call.arg_count == 1u) {
                    uint32_t sz_v = lower_expr(b, e->call.args[0]);
                    ZeusIrType ptr_int_ty = (b->target->ptr_size == 4u) ? IR_I32 : IR_I64;
                    ZeusIrType src_ty = b->fn->insts[sz_v].type;
                    if (src_ty != ptr_int_ty) {
                        uint32_t sbits = zeus_ir_type_bits(src_ty, b->target);
                        uint32_t dbits = zeus_ir_type_bits(ptr_int_ty, b->target);
                        if (sbits < dbits) {
                            sz_v = emit_inst(b, IR_ZEXT, ptr_int_ty, sz_v, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        } else if (sbits > dbits) {
                            sz_v = emit_inst(b, IR_TRUNC, ptr_int_ty, sz_v, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        }
                    }
                    b->fn->has_dyn_alloca = true;
                    return emit_inst(b, IR_DYN_ALLOCA, IR_PTR, sz_v, ZEUS_IR_NONE, ZEUS_IR_NONE);
                }
                if (strcmp(cname, "__builtin_prefetch") == 0) {
                    for (uint32_t pi = 0u; pi < e->call.arg_count; pi++) {
                        (void)lower_expr(b, e->call.args[pi]);
                    }
                    return ZEUS_IR_NONE;
                }
                if (strcmp(cname, "__builtin_huge_val") == 0 ||
                    strcmp(cname, "__builtin_huge_vall") == 0 ||
                    strcmp(cname, "__builtin_inf") == 0 ||
                    strcmp(cname, "__builtin_infl") == 0) {
                    uint64_t inf_bits = 0x7ff0000000000000ULL;
                    double dv = 0.0;
                    memcpy(&dv, &inf_bits, sizeof(dv));
                    if (is_ldouble16(e->type)) {
                        return emit_const_ld16(b, dv);
                    }
                    return emit_const_f(b, IR_F64, dv);
                }
                if (strcmp(cname, "__builtin_huge_valf") == 0 ||
                    strcmp(cname, "__builtin_inff") == 0) {
                    uint32_t inf_bits = 0x7f800000u;
                    float fv = 0.0f;
                    memcpy(&fv, &inf_bits, sizeof(fv));
                    return emit_const_f(b, IR_F32, (double)fv);
                }
                if (strcmp(cname, "__builtin_nan") == 0 ||
                    strcmp(cname, "__builtin_nanl") == 0) {
                    if (e->call.arg_count >= 1u) { (void)lower_expr(b, e->call.args[0]); }
                    uint64_t nan_bits = 0x7ff8000000000000ULL;
                    double dv = 0.0;
                    memcpy(&dv, &nan_bits, sizeof(dv));
                    if (is_ldouble16(e->type)) {
                        return emit_const_ld16(b, dv);
                    }
                    return emit_const_f(b, IR_F64, dv);
                }
                if ((strcmp(cname, "__builtin_isnan") == 0 ||
                     strcmp(cname, "__builtin_isinf") == 0 ||
                     strcmp(cname, "__builtin_isfinite") == 0) &&
                    e->call.arg_count >= 1u) {
                    uint32_t xv = lower_expr(b, e->call.args[0]);
                    if (is_ldouble16(e->call.args[0]->type)) {
                        ZeusType dbl_ty;
                        memset(&dbl_ty, 0, sizeof(dbl_ty));
                        dbl_ty.kind = TY_DOUBLE; dbl_ty.size = 8u; dbl_ty.align = 8u;
                        xv = emit_convert(b, xv, e->call.args[0]->type, &dbl_ty);
                    }
                    ZeusIrType xty = (ZeusIrType)b->fn->insts[xv].type;
                    if (xty != IR_F32 && xty != IR_F64) {
                        bool us = e->call.args[0]->type != NULL && e->call.args[0]->type->is_unsigned;
                        xv = emit_inst(b, us ? IR_UITOFP : IR_SITOFP, IR_F64, xv, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        xty = IR_F64;
                    }
                    if (strcmp(cname, "__builtin_isnan") == 0) {
                        return emit_fcmp(b, IR_CMP_NE, xv, xv);
                    }
                    if (strcmp(cname, "__builtin_isfinite") == 0) {
                        uint32_t diff = emit_inst(b, IR_FSUB, xty, xv, xv, ZEUS_IR_NONE);
                        uint32_t zero = emit_const_f(b, xty, 0.0);
                        return emit_fcmp(b, IR_CMP_EQ, diff, zero);
                    }
                    /* __builtin_isinf: (x == +inf) || (x == -inf) */
                    uint64_t pinf_b = 0x7ff0000000000000ULL;
                    uint64_t ninf_b = 0xfff0000000000000ULL;
                    double pinf = 0.0, ninf = 0.0;
                    memcpy(&pinf, &pinf_b, sizeof(pinf));
                    memcpy(&ninf, &ninf_b, sizeof(ninf));
                    uint32_t c_p = emit_const_f(b, xty, pinf);
                    uint32_t c_n = emit_const_f(b, xty, ninf);
                    uint32_t eq_p = emit_fcmp(b, IR_CMP_EQ, xv, c_p);
                    uint32_t eq_n = emit_fcmp(b, IR_CMP_EQ, xv, c_n);
                    return emit_inst(b, IR_OR, IR_I32, eq_p, eq_n, ZEUS_IR_NONE);
                }
                if ((strcmp(cname, "__builtin_isunordered") == 0 ||
                     strcmp(cname, "__builtin_isgreater") == 0 ||
                     strcmp(cname, "__builtin_isgreaterequal") == 0 ||
                     strcmp(cname, "__builtin_isless") == 0 ||
                     strcmp(cname, "__builtin_islessequal") == 0 ||
                     strcmp(cname, "__builtin_islessgreater") == 0) &&
                    e->call.arg_count >= 2u) {
                    uint32_t xv = lower_expr(b, e->call.args[0]);
                    uint32_t yv = lower_expr(b, e->call.args[1]);
                    ZeusType dbl_ty;
                    memset(&dbl_ty, 0, sizeof(dbl_ty));
                    dbl_ty.kind = TY_DOUBLE; dbl_ty.size = 8u; dbl_ty.align = 8u;
                    if (is_ldouble16(e->call.args[0]->type)) {
                        xv = emit_convert(b, xv, e->call.args[0]->type, &dbl_ty);
                    }
                    if (is_ldouble16(e->call.args[1]->type)) {
                        yv = emit_convert(b, yv, e->call.args[1]->type, &dbl_ty);
                    }
                    ZeusIrType xty = (ZeusIrType)b->fn->insts[xv].type;
                    ZeusIrType yty = (ZeusIrType)b->fn->insts[yv].type;
                    ZeusIrType cty = (xty == IR_F32 && yty == IR_F32) ? IR_F32 : IR_F64;
                    if (xty == IR_F32 && cty == IR_F64) {
                        xv = emit_inst(b, IR_FEXT, IR_F64, xv, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    } else if (xty != IR_F32 && xty != IR_F64) {
                        bool us = e->call.args[0]->type != NULL && e->call.args[0]->type->is_unsigned;
                        xv = emit_inst(b, us ? IR_UITOFP : IR_SITOFP, cty, xv, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    }
                    if (yty == IR_F32 && cty == IR_F64) {
                        yv = emit_inst(b, IR_FEXT, IR_F64, yv, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    } else if (yty != IR_F32 && yty != IR_F64) {
                        bool us = e->call.args[1]->type != NULL && e->call.args[1]->type->is_unsigned;
                        yv = emit_inst(b, us ? IR_UITOFP : IR_SITOFP, cty, yv, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    }
                    if (strcmp(cname, "__builtin_isunordered") == 0) {
                        uint32_t nx = emit_fcmp(b, IR_CMP_NE, xv, xv);
                        uint32_t ny = emit_fcmp(b, IR_CMP_NE, yv, yv);
                        return emit_inst(b, IR_OR, IR_I32, nx, ny, ZEUS_IR_NONE);
                    }
                    if (strcmp(cname, "__builtin_isgreater") == 0) {
                        return emit_fcmp(b, IR_CMP_SGT, xv, yv);
                    }
                    if (strcmp(cname, "__builtin_isgreaterequal") == 0) {
                        return emit_fcmp(b, IR_CMP_SGE, xv, yv);
                    }
                    if (strcmp(cname, "__builtin_isless") == 0) {
                        return emit_fcmp(b, IR_CMP_SLT, xv, yv);
                    }
                    if (strcmp(cname, "__builtin_islessequal") == 0) {
                        return emit_fcmp(b, IR_CMP_SLE, xv, yv);
                    }
                    /* __builtin_islessgreater: (x < y) || (x > y) */
                    uint32_t lt = emit_fcmp(b, IR_CMP_SLT, xv, yv);
                    uint32_t gt = emit_fcmp(b, IR_CMP_SGT, xv, yv);
                    return emit_inst(b, IR_OR, IR_I32, lt, gt, ZEUS_IR_NONE);
                }
                if (strcmp(cname, "__builtin_zeus_syscall") == 0 && e->call.arg_count == 7u) {
                    ZeusType i64_ty;
                    memset(&i64_ty, 0, sizeof(i64_ty));
                    i64_ty.kind = TY_LLONG;
                    i64_ty.size = 8u;
                    i64_ty.align = 8u;
                    uint32_t svals[7];
                    for (uint32_t si = 0u; si < 7u; si++) {
                        uint32_t av = lower_expr(b, e->call.args[si]);
                        svals[si] = emit_convert(b, av, e->call.args[si]->type, &i64_ty);
                    }
                    uint32_t ap = zeus_ir_alloc_arg_pool(b->fn, 7u);
                    ZeusIrCallInfo *ci = ZEUS_ARENA_NEW(b->arena, ZeusIrCallInfo);
                    ci->arg_abis = ZEUS_ARENA_NEW_ARRAY(b->arena, ZeusAbiType, 7u);
                    ZeusAbiType i64_abi = zeus_classify_abi_type(&i64_ty, b->target);
                    for (uint32_t si = 0u; si < 7u; si++) {
                        b->fn->arg_pool[ap + si] = svals[si];
                        ci->arg_abis[si] = i64_abi;
                    }
                    ci->ret_abi = i64_abi;
                    ci->fixed_arg_count = 7u;
                    ZeusIrInst *ins = ir_alloc_inst(b->fn, IR_CALL, IR_I64);
                    ins->sym = zeus_intern(b->interner, "__zeus_inline_syscall");
                    ins->arg_start = ap;
                    ins->arg_count = 7u;
                    ins->call_ret_ptr = ZEUS_IR_NONE;
                    ins->call = ci;
                    uint32_t id = ins->id;
                    ir_append_inst_b(b, id);
                    return id;
                }
                if (strncmp(cname, "__builtin_zeus_v", 16u) == 0) {
                    const char *vsuf = cname + 16u;
                    if (strncmp(vsuf, "load_", 5u) == 0 && e->call.arg_count == 1u) {
                        uint32_t ptr = lower_expr(b, e->call.args[0]);
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        if (is_vec64_type(e->type)) {
                            uint32_t dv = emit_inst(b, IR_LOAD, IR_F64, ptr, ZEUS_IR_NONE, ZEUS_IR_NONE);
                            (void)emit_inst(b, IR_STORE, IR_VOID, slot, dv, ZEUS_IR_NONE);
                            return slot;
                        }
                        ZeusIrType vty = vec_type_to_ir(e->type, b->target);
                        uint32_t vv = emit_inst(b, IR_VLOAD, vty, ptr, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        (void)emit_inst(b, IR_VSTORE, IR_VOID, slot, vv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if (strcmp(vsuf, "store") == 0 && e->call.arg_count == 2u) {
                        uint32_t ptr = lower_expr(b, e->call.args[0]);
                        uint32_t vp = lower_expr(b, e->call.args[1]);
                        if (is_vec64_type(e->call.args[1]->type)) {
                            uint32_t dv = emit_inst(b, IR_LOAD, IR_F64, vp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                            (void)emit_inst(b, IR_STORE, IR_VOID, ptr, dv, ZEUS_IR_NONE);
                            return ZEUS_IR_NONE;
                        }
                        ZeusIrType vty = vec_type_to_ir(e->call.args[1]->type, b->target);
                        uint32_t vv = emit_inst(b, IR_VLOAD, vty, vp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        (void)emit_inst(b, IR_VSTORE, IR_VOID, ptr, vv, ZEUS_IR_NONE);
                        return ZEUS_IR_NONE;
                    }
                    if (strncmp(vsuf, "splat_", 6u) == 0 && e->call.arg_count == 1u) {
                        uint32_t sv = lower_expr(b, e->call.args[0]);
                        sv = emit_convert(b, sv, e->call.args[0]->type, e->type->base);
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        if (is_vec64_type(e->type)) {
                            uint32_t dv = emit_inst(b, IR_VNEON, IR_F64, sv, ZEUS_IR_NONE, ZEUS_IR_NONE);
                            b->fn->insts[dv].cmp = (uint8_t)IR_VNEON_DUP64;
                            b->fn->insts[dv].imm_u64 = e->type->base->size;
                            (void)emit_inst(b, IR_STORE, IR_VOID, slot, dv, ZEUS_IR_NONE);
                            return slot;
                        }
                        ZeusIrType vty = vec_type_to_ir(e->type, b->target);
                        uint32_t vv = emit_inst(b, IR_VSPLAT, vty, sv, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        (void)emit_inst(b, IR_VSTORE, IR_VOID, slot, vv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if (strncmp(vsuf, "bitcast_", 8u) == 0 && e->call.arg_count == 1u) {
                        uint32_t sp = lower_expr(b, e->call.args[0]);
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        if (is_vec64_type(e->type)) {
                            uint32_t dv = emit_inst(b, IR_LOAD, IR_F64, sp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                            (void)emit_inst(b, IR_STORE, IR_VOID, slot, dv, ZEUS_IR_NONE);
                            return slot;
                        }
                        ZeusIrType src_vty = vec_type_to_ir(e->call.args[0]->type, b->target);
                        ZeusIrType dst_vty = vec_type_to_ir(e->type, b->target);
                        uint32_t sv = emit_inst(b, IR_VLOAD, src_vty, sp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t dv = (src_vty == dst_vty)
                                          ? sv
                                          : emit_inst(b, IR_VBITCAST, dst_vty, sv, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        (void)emit_inst(b, IR_VSTORE, IR_VOID, slot, dv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if ((strcmp(vsuf, "getlow") == 0 || strcmp(vsuf, "gethigh") == 0) &&
                        e->call.arg_count == 1u) {
                        ZeusIrType avty = vec_type_to_ir(e->call.args[0]->type, b->target);
                        uint32_t ap = lower_expr(b, e->call.args[0]);
                        uint32_t av = emit_inst(b, IR_VLOAD, avty, ap, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t dv = emit_inst(b, IR_VNEON, IR_F64, av, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        b->fn->insts[dv].cmp = (uint8_t)(vsuf[3] == 'l' ? IR_VNEON_GET_LOW : IR_VNEON_GET_HIGH);
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        (void)emit_inst(b, IR_STORE, IR_VOID, slot, dv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if (strcmp(vsuf, "combine") == 0 && e->call.arg_count == 2u) {
                        ZeusIrType rvty = vec_type_to_ir(e->type, b->target);
                        uint32_t ap = lower_expr(b, e->call.args[0]);
                        uint32_t bp = lower_expr(b, e->call.args[1]);
                        uint32_t av = emit_inst(b, IR_LOAD, IR_F64, ap, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t bv = emit_inst(b, IR_LOAD, IR_F64, bp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t rv = emit_inst(b, IR_VNEON, rvty, av, bv, ZEUS_IR_NONE);
                        b->fn->insts[rv].cmp = (uint8_t)IR_VNEON_COMBINE;
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        (void)emit_inst(b, IR_VSTORE, IR_VOID, slot, rv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if ((strcmp(vsuf, "smlal") == 0 || strcmp(vsuf, "umlal") == 0) &&
                        e->call.arg_count == 3u) {
                        ZeusIrType rvty = vec_type_to_ir(e->type, b->target);
                        uint32_t accp = lower_expr(b, e->call.args[0]);
                        uint32_t ap = lower_expr(b, e->call.args[1]);
                        uint32_t bp = lower_expr(b, e->call.args[2]);
                        uint32_t accv = emit_inst(b, IR_VLOAD, rvty, accp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t av = emit_inst(b, IR_LOAD, IR_F64, ap, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t bv = emit_inst(b, IR_LOAD, IR_F64, bp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t rv = emit_inst(b, IR_VNEON, rvty, accv, av, bv);
                        b->fn->insts[rv].cmp = (uint8_t)(vsuf[0] == 'u' ? IR_VNEON_UMLAL : IR_VNEON_SMLAL);
                        b->fn->insts[rv].imm_u64 = e->call.args[1]->type->base->size;
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        (void)emit_inst(b, IR_VSTORE, IR_VOID, slot, rv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if ((strcmp(vsuf, "smull") == 0 || strcmp(vsuf, "umull") == 0) &&
                        e->call.arg_count == 2u) {
                        ZeusIrType rvty = vec_type_to_ir(e->type, b->target);
                        uint32_t ap = lower_expr(b, e->call.args[0]);
                        uint32_t bp = lower_expr(b, e->call.args[1]);
                        uint32_t av = emit_inst(b, IR_LOAD, IR_F64, ap, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t bv = emit_inst(b, IR_LOAD, IR_F64, bp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t rv = emit_inst(b, IR_VNEON, rvty, av, bv, ZEUS_IR_NONE);
                        b->fn->insts[rv].cmp = (uint8_t)(vsuf[0] == 'u' ? IR_VNEON_UMULL : IR_VNEON_SMULL);
                        b->fn->insts[rv].imm_u64 = e->call.args[0]->type->base->size;
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        (void)emit_inst(b, IR_VSTORE, IR_VOID, slot, rv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if ((strcmp(vsuf, "xtn") == 0 || strcmp(vsuf, "sqxtn") == 0 ||
                         strcmp(vsuf, "uqxtn") == 0 || strcmp(vsuf, "sqxtun") == 0) &&
                        e->call.arg_count == 1u) {
                        ZeusIrType avty = vec_type_to_ir(e->call.args[0]->type, b->target);
                        uint32_t ap = lower_expr(b, e->call.args[0]);
                        uint32_t av = emit_inst(b, IR_VLOAD, avty, ap, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t dv = emit_inst(b, IR_VNEON, IR_F64, av, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint8_t sub = (vsuf[0] == 'x') ? (uint8_t)IR_VNEON_XTN
                                    : (vsuf[0] == 'u') ? (uint8_t)IR_VNEON_UQXTN
                                    : (vsuf[4] == 'u') ? (uint8_t)IR_VNEON_SQXTUN
                                                       : (uint8_t)IR_VNEON_SQXTN;
                        b->fn->insts[dv].cmp = sub;
                        b->fn->insts[dv].imm_u64 = e->type->base->size;
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        (void)emit_inst(b, IR_STORE, IR_VOID, slot, dv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if ((strcmp(vsuf, "sshll") == 0 || strcmp(vsuf, "ushll") == 0) &&
                        e->call.arg_count == 2u) {
                        ZeusIrType rvty = vec_type_to_ir(e->type, b->target);
                        uint32_t ap = lower_expr(b, e->call.args[0]);
                        uint32_t av = emit_inst(b, IR_LOAD, IR_F64, ap, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        int64_t sh = 0;
                        (void)zeus_eval_const_int(e->call.args[1], b->diags, &sh);
                        uint32_t rv = emit_inst(b, IR_VNEON, rvty, av, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        b->fn->insts[rv].cmp = (uint8_t)(vsuf[0] == 'u' ? IR_VNEON_USHLL : IR_VNEON_SSHLL);
                        b->fn->insts[rv].imm_u64 = (e->call.args[0]->type->base->size << 8) | ((uint64_t)sh & 0xffu);
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        (void)emit_inst(b, IR_VSTORE, IR_VOID, slot, rv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if ((strcmp(vsuf, "shrn") == 0 || strcmp(vsuf, "rshrn") == 0 ||
                         strcmp(vsuf, "sqrshrun") == 0) &&
                        e->call.arg_count == 2u) {
                        ZeusIrType avty = vec_type_to_ir(e->call.args[0]->type, b->target);
                        uint32_t ap = lower_expr(b, e->call.args[0]);
                        uint32_t av = emit_inst(b, IR_VLOAD, avty, ap, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        int64_t sh = 0;
                        (void)zeus_eval_const_int(e->call.args[1], b->diags, &sh);
                        uint32_t dv = emit_inst(b, IR_VNEON, IR_F64, av, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        b->fn->insts[dv].cmp = (uint8_t)(vsuf[0] == 'r' ? IR_VNEON_RSHRN
                                                       : (vsuf[1] == 'q' ? IR_VNEON_SQRSHRUN : IR_VNEON_SHRN));
                        b->fn->insts[dv].imm_u64 = (e->type->base->size << 8) | ((uint64_t)sh & 0xffu);
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        (void)emit_inst(b, IR_STORE, IR_VOID, slot, dv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if ((strcmp(vsuf, "sdot") == 0 || strcmp(vsuf, "udot") == 0) &&
                        e->call.arg_count == 3u) {
                        uint32_t accp = lower_expr(b, e->call.args[0]);
                        uint32_t ap = lower_expr(b, e->call.args[1]);
                        uint32_t bp = lower_expr(b, e->call.args[2]);
                        uint32_t accv = emit_inst(b, IR_VLOAD, IR_V4I32, accp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t av = emit_inst(b, IR_VLOAD, IR_V16I8, ap, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t bv = emit_inst(b, IR_VLOAD, IR_V16I8, bp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t rv = emit_inst(b, IR_VNEON, IR_V4I32, accv, av, bv);
                        b->fn->insts[rv].cmp = (uint8_t)(vsuf[0] == 'u' ? IR_VNEON_UDOT : IR_VNEON_SDOT);
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        (void)emit_inst(b, IR_VSTORE, IR_VOID, slot, rv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if ((strcmp(vsuf, "sdot64") == 0 || strcmp(vsuf, "udot64") == 0) &&
                        e->call.arg_count == 3u) {
                        uint32_t accp = lower_expr(b, e->call.args[0]);
                        uint32_t ap = lower_expr(b, e->call.args[1]);
                        uint32_t bp = lower_expr(b, e->call.args[2]);
                        uint32_t accv = emit_inst(b, IR_LOAD, IR_F64, accp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t av = emit_inst(b, IR_LOAD, IR_F64, ap, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t bv = emit_inst(b, IR_LOAD, IR_F64, bp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t dv = emit_inst(b, IR_VNEON, IR_F64, accv, av, bv);
                        b->fn->insts[dv].cmp = (uint8_t)(vsuf[0] == 'u' ? IR_VNEON_UDOT64 : IR_VNEON_SDOT64);
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        (void)emit_inst(b, IR_STORE, IR_VOID, slot, dv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if ((strcmp(vsuf, "fsqrtq") == 0 || strcmp(vsuf, "frintpq") == 0) &&
                        e->call.arg_count == 1u) {
                        ZeusIrType vty = vec_type_to_ir(e->type, b->target);
                        uint32_t ap = lower_expr(b, e->call.args[0]);
                        uint32_t av = emit_inst(b, IR_VLOAD, vty, ap, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t rv = emit_inst(b, IR_VNEON, vty, av, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        b->fn->insts[rv].cmp = (uint8_t)(vsuf[1] == 's' ? IR_VNEON_FSQRTQ : IR_VNEON_FRINTPQ);
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        (void)emit_inst(b, IR_VSTORE, IR_VOID, slot, rv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if (strcmp(vsuf, "fmaxq") == 0 && e->call.arg_count == 2u) {
                        ZeusIrType vty = vec_type_to_ir(e->type, b->target);
                        uint32_t ap = lower_expr(b, e->call.args[0]);
                        uint32_t bp = lower_expr(b, e->call.args[1]);
                        uint32_t av = emit_inst(b, IR_VLOAD, vty, ap, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t bv = emit_inst(b, IR_VLOAD, vty, bp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t rv = emit_inst(b, IR_VNEON, vty, av, bv, ZEUS_IR_NONE);
                        b->fn->insts[rv].cmp = (uint8_t)IR_VNEON_FMAXQ;
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        (void)emit_inst(b, IR_VSTORE, IR_VOID, slot, rv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if ((strcmp(vsuf, "fcvtzs") == 0 || strcmp(vsuf, "fcvtzu") == 0) &&
                        e->call.arg_count == 1u) {
                        uint32_t ap = lower_expr(b, e->call.args[0]);
                        uint32_t av = emit_inst(b, IR_VLOAD, IR_V4F32, ap, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t rv = emit_inst(b, IR_VNEON, IR_V4I32, av, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        b->fn->insts[rv].cmp = (uint8_t)IR_VNEON_FCVTZS;
                        b->fn->insts[rv].imm_u64 = (vsuf[5] == 'u') ? 1u : 0u;
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        (void)emit_inst(b, IR_VSTORE, IR_VOID, slot, rv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if (strcmp(vsuf, "sqaddq") == 0 && e->call.arg_count == 2u) {
                        ZeusIrType vty = vec_type_to_ir(e->type, b->target);
                        uint32_t ap = lower_expr(b, e->call.args[0]);
                        uint32_t bp = lower_expr(b, e->call.args[1]);
                        uint32_t av = emit_inst(b, IR_VLOAD, vty, ap, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t bv = emit_inst(b, IR_VLOAD, vty, bp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t rv = emit_inst(b, IR_VNEON, vty, av, bv, ZEUS_IR_NONE);
                        b->fn->insts[rv].cmp = (uint8_t)IR_VNEON_SQADDQ;
                        uint64_t is_u = e->type->base->is_unsigned ? 1u : 0u;
                        b->fn->insts[rv].imm_u64 = (is_u << 8) | (e->type->base->size & 0xffu);
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        (void)emit_inst(b, IR_VSTORE, IR_VOID, slot, rv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if (strcmp(vsuf, "frintp64") == 0 && e->call.arg_count == 1u) {
                        uint32_t ap = lower_expr(b, e->call.args[0]);
                        uint32_t av = emit_inst(b, IR_LOAD, IR_F64, ap, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t dv = emit_inst(b, IR_VNEON, IR_F64, av, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        b->fn->insts[dv].cmp = (uint8_t)IR_VNEON_FRINTP64;
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        (void)emit_inst(b, IR_STORE, IR_VOID, slot, dv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if ((strcmp(vsuf, "sshl64") == 0 || strcmp(vsuf, "ushl64") == 0) &&
                        e->call.arg_count == 2u) {
                        uint32_t ap = lower_expr(b, e->call.args[0]);
                        uint32_t bp = lower_expr(b, e->call.args[1]);
                        uint32_t av = emit_inst(b, IR_LOAD, IR_F64, ap, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t bv = emit_inst(b, IR_LOAD, IR_F64, bp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t dv = emit_inst(b, IR_VNEON, IR_F64, av, bv, ZEUS_IR_NONE);
                        b->fn->insts[dv].cmp = (uint8_t)IR_VNEON_SSHL64;
                        b->fn->insts[dv].imm_u64 = (vsuf[0] == 'u') ? 1u : 0u;
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        (void)emit_inst(b, IR_STORE, IR_VOID, slot, dv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if (strcmp(vsuf, "fcvtl_f32_f16") == 0 && e->call.arg_count == 1u) {
                        uint32_t ap = lower_expr(b, e->call.args[0]);
                        uint32_t av = emit_inst(b, IR_LOAD, IR_F64, ap, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t rv = emit_inst(b, IR_VNEON, IR_V4F32, av, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        b->fn->insts[rv].cmp = (uint8_t)IR_VNEON_FCVTL_F32_F16;
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        (void)emit_inst(b, IR_VSTORE, IR_VOID, slot, rv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if (strcmp(vsuf, "fcvtl2_f32_f16") == 0 && e->call.arg_count == 1u) {
                        uint32_t ap = lower_expr(b, e->call.args[0]);
                        uint32_t av = emit_inst(b, IR_VLOAD, IR_V8I16, ap, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t rv = emit_inst(b, IR_VNEON, IR_V4F32, av, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        b->fn->insts[rv].cmp = (uint8_t)IR_VNEON_FCVTL2_F32_F16;
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        (void)emit_inst(b, IR_VSTORE, IR_VOID, slot, rv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if (strcmp(vsuf, "fcvtn_f16_f32") == 0 && e->call.arg_count == 1u) {
                        uint32_t ap = lower_expr(b, e->call.args[0]);
                        uint32_t av = emit_inst(b, IR_VLOAD, IR_V4F32, ap, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t dv = emit_inst(b, IR_VNEON, IR_F64, av, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        b->fn->insts[dv].cmp = (uint8_t)IR_VNEON_FCVTN_F16_F32;
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        (void)emit_inst(b, IR_STORE, IR_VOID, slot, dv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if (strcmp(vsuf, "fcvtn2_f16_f32") == 0 && e->call.arg_count == 2u) {
                        uint32_t lp = lower_expr(b, e->call.args[0]);
                        uint32_t hp = lower_expr(b, e->call.args[1]);
                        uint32_t lv = emit_inst(b, IR_LOAD, IR_F64, lp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t hv = emit_inst(b, IR_VLOAD, IR_V4F32, hp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t rv = emit_inst(b, IR_VNEON, IR_V8I16, lv, hv, ZEUS_IR_NONE);
                        b->fn->insts[rv].cmp = (uint8_t)IR_VNEON_FCVTN2_F16_F32;
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        (void)emit_inst(b, IR_VSTORE, IR_VOID, slot, rv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if ((strcmp(vsuf, "fadd_f16") == 0 || strcmp(vsuf, "fsub_f16") == 0 ||
                         strcmp(vsuf, "fmul_f16") == 0 || strcmp(vsuf, "fdiv_f16") == 0 ||
                         strcmp(vsuf, "fmax_f16") == 0 || strcmp(vsuf, "fmin_f16") == 0) &&
                        e->call.arg_count == 2u) {
                        uint64_t fop = (strcmp(vsuf, "fadd_f16") == 0) ? 0u
                                     : (strcmp(vsuf, "fsub_f16") == 0) ? 1u
                                     : (strcmp(vsuf, "fmul_f16") == 0) ? 2u
                                     : (strcmp(vsuf, "fdiv_f16") == 0) ? 3u
                                     : (strcmp(vsuf, "fmax_f16") == 0) ? 4u : 5u;
                        bool is_q = !is_vec64_type(e->type);
                        ZeusIrType vty = is_q ? IR_V8I16 : IR_F64;
                        uint32_t ap = lower_expr(b, e->call.args[0]);
                        uint32_t bp = lower_expr(b, e->call.args[1]);
                        uint32_t av = emit_inst(b, is_q ? IR_VLOAD : IR_LOAD, vty, ap, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t bv = emit_inst(b, is_q ? IR_VLOAD : IR_LOAD, vty, bp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t rv = emit_inst(b, IR_VNEON, vty, av, bv, ZEUS_IR_NONE);
                        b->fn->insts[rv].cmp = (uint8_t)IR_VNEON_F16_BINOP;
                        b->fn->insts[rv].imm_u64 = fop;
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        (void)emit_inst(b, is_q ? IR_VSTORE : IR_STORE, IR_VOID, slot, rv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if ((strcmp(vsuf, "fmla_f16") == 0 || strcmp(vsuf, "fmls_f16") == 0) &&
                        e->call.arg_count == 3u) {
                        bool is_q = !is_vec64_type(e->type);
                        ZeusIrType vty = is_q ? IR_V8I16 : IR_F64;
                        uint32_t accp = lower_expr(b, e->call.args[0]);
                        uint32_t ap = lower_expr(b, e->call.args[1]);
                        uint32_t bp = lower_expr(b, e->call.args[2]);
                        uint32_t accv = emit_inst(b, is_q ? IR_VLOAD : IR_LOAD, vty, accp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t av = emit_inst(b, is_q ? IR_VLOAD : IR_LOAD, vty, ap, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t bv = emit_inst(b, is_q ? IR_VLOAD : IR_LOAD, vty, bp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t rv = emit_inst(b, IR_VNEON, vty, accv, av, bv);
                        b->fn->insts[rv].cmp = (uint8_t)IR_VNEON_F16_FMA;
                        b->fn->insts[rv].imm_u64 = (vsuf[3] == 's') ? 1u : 0u;
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        (void)emit_inst(b, is_q ? IR_VSTORE : IR_STORE, IR_VOID, slot, rv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if ((strcmp(vsuf, "fneg_f16") == 0 || strcmp(vsuf, "fabs_f16") == 0 ||
                         strcmp(vsuf, "fsqrt_f16") == 0) &&
                        e->call.arg_count == 1u) {
                        uint64_t uop = (vsuf[1] == 'n') ? 0u : ((vsuf[1] == 'a') ? 1u : 2u);
                        bool is_q = !is_vec64_type(e->type);
                        ZeusIrType vty = is_q ? IR_V8I16 : IR_F64;
                        uint32_t ap = lower_expr(b, e->call.args[0]);
                        uint32_t av = emit_inst(b, is_q ? IR_VLOAD : IR_LOAD, vty, ap, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t rv = emit_inst(b, IR_VNEON, vty, av, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        b->fn->insts[rv].cmp = (uint8_t)IR_VNEON_F16_UNOP;
                        b->fn->insts[rv].imm_u64 = uop;
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        (void)emit_inst(b, is_q ? IR_VSTORE : IR_STORE, IR_VOID, slot, rv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if (strcmp(vsuf, "getlane") == 0 && e->call.arg_count == 2u) {
                        const ZeusType *vcty = e->call.args[0]->type;
                        int64_t lane = 0;
                        if (b->target->arch == ZEUS_ARCH_ARM64 &&
                            zeus_eval_const_int(e->call.args[1], NULL, &lane) && lane >= 0) {
                            bool is_q = !is_vec64_type(vcty);
                            ZeusIrType vty = is_q ? vec_type_to_ir(vcty, b->target) : IR_F64;
                            uint32_t vp = lower_expr(b, e->call.args[0]);
                            uint32_t vv = emit_inst(b, is_q ? IR_VLOAD : IR_LOAD, vty, vp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                            ZeusIrType rty = ast_type_to_ir(e->type);
                            uint32_t rv = emit_inst(b, IR_VNEON, rty, vv, ZEUS_IR_NONE, ZEUS_IR_NONE);
                            b->fn->insts[rv].cmp = (uint8_t)IR_VNEON_GET_LANE;
                            b->fn->insts[rv].imm_u64 = (uint64_t)lane;
                            return rv;
                        }
                        uint32_t vp = lower_expr(b, e->call.args[0]);
                        uint32_t idx = lower_expr(b, e->call.args[1]);
                        ZeusIrType pint = b->target->ptr_size == 8u ? IR_I64 : IR_I32;
                        ZeusIrType ity = b->fn->insts[idx].type;
                        if (ity != pint) {
                            idx = emit_inst(b, IR_ZEXT, pint, idx, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        }
                        uint32_t esz = emit_const_i(b, pint, e->type->size);
                        uint32_t off = emit_inst(b, IR_MUL, pint, idx, esz, ZEUS_IR_NONE);
                        uint32_t pi = emit_inst(b, IR_PTRTOINT, pint, vp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t ai = emit_inst(b, IR_ADD, pint, pi, off, ZEUS_IR_NONE);
                        uint32_t ap = emit_inst(b, IR_INTTOPTR, IR_PTR, ai, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        return emit_inst(b, IR_LOAD, ast_type_to_ir(e->type), ap, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    }
                    if (strcmp(vsuf, "movmask") == 0 && e->call.arg_count == 1u) {
                        ZeusIrType vty = vec_type_to_ir(e->call.args[0]->type, b->target);
                        uint32_t sp = lower_expr(b, e->call.args[0]);
                        uint32_t sv = emit_inst(b, IR_VLOAD, vty, sp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        return emit_inst(b, IR_VMOVMASK, IR_I32, sv, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    }
                    if (strcmp(vsuf, "reduce") == 0 && e->call.arg_count == 2u) {
                        ZeusIrType vty = vec_type_to_ir(e->call.args[0]->type, b->target);
                        uint32_t sp = lower_expr(b, e->call.args[0]);
                        uint32_t sv = emit_inst(b, IR_VLOAD, vty, sp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        int64_t rkind = 0;
                        (void)zeus_eval_const_int(e->call.args[1], b->diags, &rkind);
                        static const ZeusIrOp k_rops[8] = {
                            IR_VREDUCE_ADD, IR_VREDUCE_AND, IR_VREDUCE_OR, IR_VREDUCE_XOR,
                            IR_VREDUCE_SMIN, IR_VREDUCE_SMAX, IR_VREDUCE_UMIN, IR_VREDUCE_UMAX
                        };
                        ZeusIrOp rop = k_rops[(rkind >= 0 && rkind < 8) ? (uint32_t)rkind : 0u];
                        ZeusIrType rty = ast_type_to_ir(e->type);
                        return emit_inst(b, rop, rty, sv, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    }
                    if (strcmp(vsuf, "cmp") == 0 && e->call.arg_count == 3u) {
                        ZeusIrType avty = vec_type_to_ir(e->call.args[0]->type, b->target);
                        ZeusIrType rvty = vec_type_to_ir(e->type, b->target);
                        uint32_t ap = lower_expr(b, e->call.args[0]);
                        uint32_t bp = lower_expr(b, e->call.args[1]);
                        uint32_t av = emit_inst(b, IR_VLOAD, avty, ap, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t bv = emit_inst(b, IR_VLOAD, avty, bp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        int64_t cid = 0;
                        (void)zeus_eval_const_int(e->call.args[2], b->diags, &cid);
                        uint32_t cv = emit_inst(b, IR_VCMP, rvty, av, bv, ZEUS_IR_NONE);
                        b->fn->insts[cv].cmp = (uint8_t)cid;
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        (void)emit_inst(b, IR_VSTORE, IR_VOID, slot, cv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if (strcmp(vsuf, "select") == 0 && e->call.arg_count == 3u) {
                        ZeusIrType mvty = vec_type_to_ir(e->call.args[0]->type, b->target);
                        ZeusIrType rvty = vec_type_to_ir(e->type, b->target);
                        uint32_t mp = lower_expr(b, e->call.args[0]);
                        uint32_t tp = lower_expr(b, e->call.args[1]);
                        uint32_t fp = lower_expr(b, e->call.args[2]);
                        uint32_t mv = emit_inst(b, IR_VLOAD, mvty, mp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t tv = emit_inst(b, IR_VLOAD, rvty, tp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t fv = emit_inst(b, IR_VLOAD, rvty, fp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t sv = emit_inst(b, IR_VSELECT, rvty, mv, tv, fv);
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        (void)emit_inst(b, IR_VSTORE, IR_VOID, slot, sv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if (strcmp(vsuf, "shuffle") == 0 && e->call.arg_count == 3u) {
                        ZeusIrType vty = vec_type_to_ir(e->type, b->target);
                        uint32_t ap = lower_expr(b, e->call.args[0]);
                        uint32_t bp = lower_expr(b, e->call.args[1]);
                        uint32_t av = emit_inst(b, IR_VLOAD, vty, ap, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t bv = emit_inst(b, IR_VLOAD, vty, bp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        int64_t mode = 0;
                        (void)zeus_eval_const_int(e->call.args[2], b->diags, &mode);
                        uint32_t rv = emit_inst(b, IR_VSHUFFLE, vty, av, bv, ZEUS_IR_NONE);
                        b->fn->insts[rv].cmp = (uint8_t)mode;
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        (void)emit_inst(b, IR_VSTORE, IR_VOID, slot, rv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if (strcmp(vsuf, "ext") == 0 && e->call.arg_count == 3u) {
                        ZeusIrType vty = vec_type_to_ir(e->type, b->target);
                        uint32_t ap = lower_expr(b, e->call.args[0]);
                        uint32_t bp = lower_expr(b, e->call.args[1]);
                        uint32_t av = emit_inst(b, IR_VLOAD, vty, ap, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t bv = emit_inst(b, IR_VLOAD, vty, bp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        int64_t bshift = 0;
                        (void)zeus_eval_const_int(e->call.args[2], b->diags, &bshift);
                        uint32_t rv = emit_inst(b, IR_VEXT, vty, av, bv, ZEUS_IR_NONE);
                        b->fn->insts[rv].imm_u64 = (uint64_t)bshift & 15u;
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        (void)emit_inst(b, IR_VSTORE, IR_VOID, slot, rv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if (strcmp(vsuf, "shift") == 0 && e->call.arg_count == 3u) {
                        ZeusIrType vty = vec_type_to_ir(e->type, b->target);
                        uint32_t ap = lower_expr(b, e->call.args[0]);
                        uint32_t av = emit_inst(b, IR_VLOAD, vty, ap, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        int64_t sam = 0, skind = 0;
                        (void)zeus_eval_const_int(e->call.args[1], b->diags, &sam);
                        (void)zeus_eval_const_int(e->call.args[2], b->diags, &skind);
                        uint32_t rv = emit_inst(b, IR_VSHIFT, vty, av, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        b->fn->insts[rv].imm_u64 = (uint64_t)sam;
                        b->fn->insts[rv].cmp = (uint8_t)skind;
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        (void)emit_inst(b, IR_VSTORE, IR_VOID, slot, rv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if ((strcmp(vsuf, "aese") == 0 || strcmp(vsuf, "aesd") == 0) && e->call.arg_count == 2u) {
                        uint32_t ap = lower_expr(b, e->call.args[0]);
                        uint32_t bp = lower_expr(b, e->call.args[1]);
                        uint32_t av = emit_inst(b, IR_VLOAD, IR_V16I8, ap, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t bv = emit_inst(b, IR_VLOAD, IR_V16I8, bp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t rv = emit_inst(b, IR_VAES, IR_V16I8, av, bv, ZEUS_IR_NONE);
                        b->fn->insts[rv].cmp = (uint8_t)((vsuf[3] == 'e') ? 0u : 1u);
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        (void)emit_inst(b, IR_VSTORE, IR_VOID, slot, rv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if ((strcmp(vsuf, "aesmc") == 0 || strcmp(vsuf, "aesimc") == 0) && e->call.arg_count == 1u) {
                        uint32_t ap = lower_expr(b, e->call.args[0]);
                        uint32_t av = emit_inst(b, IR_VLOAD, IR_V16I8, ap, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t rv = emit_inst(b, IR_VAES, IR_V16I8, av, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        b->fn->insts[rv].cmp = (uint8_t)((vsuf[3] == 'm') ? 2u : 3u);
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        (void)emit_inst(b, IR_VSTORE, IR_VOID, slot, rv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if ((strcmp(vsuf, "sha256h") == 0 || strcmp(vsuf, "sha256h2") == 0 ||
                         strcmp(vsuf, "sha256su1") == 0) && e->call.arg_count == 3u) {
                        uint32_t ap = lower_expr(b, e->call.args[0]);
                        uint32_t bp = lower_expr(b, e->call.args[1]);
                        uint32_t cp = lower_expr(b, e->call.args[2]);
                        uint32_t av = emit_inst(b, IR_VLOAD, IR_V4I32, ap, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t bv = emit_inst(b, IR_VLOAD, IR_V4I32, bp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t cv = emit_inst(b, IR_VLOAD, IR_V4I32, cp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t rv = emit_inst(b, IR_VSHA256, IR_V4I32, av, bv, cv);
                        b->fn->insts[rv].cmp = (uint8_t)((strcmp(vsuf, "sha256h") == 0) ? 0u
                                             : (strcmp(vsuf, "sha256h2") == 0 ? 1u : 3u));
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        (void)emit_inst(b, IR_VSTORE, IR_VOID, slot, rv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if (strcmp(vsuf, "sha256su0") == 0 && e->call.arg_count == 2u) {
                        uint32_t ap = lower_expr(b, e->call.args[0]);
                        uint32_t bp = lower_expr(b, e->call.args[1]);
                        uint32_t av = emit_inst(b, IR_VLOAD, IR_V4I32, ap, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t bv = emit_inst(b, IR_VLOAD, IR_V4I32, bp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t rv = emit_inst(b, IR_VSHA256, IR_V4I32, av, bv, ZEUS_IR_NONE);
                        b->fn->insts[rv].cmp = 2u;
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        (void)emit_inst(b, IR_VSTORE, IR_VOID, slot, rv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if (strcmp(vsuf, "not") == 0 && e->call.arg_count == 1u) {
                        ZeusIrType vty = vec_type_to_ir(e->type, b->target);
                        uint32_t ap = lower_expr(b, e->call.args[0]);
                        uint32_t av = emit_inst(b, IR_VLOAD, vty, ap, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        ZeusIrType bt = zeus_ir_type_is_vec256(vty) ? IR_V32I8 : IR_V16I8;
                        uint32_t avb = (vty == bt) ? av : emit_inst(b, IR_VBITCAST, bt, av, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t ff = emit_const_i(b, IR_I8, 0xffu);
                        uint32_t all1 = emit_inst(b, IR_VSPLAT, bt, ff, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t nvb = emit_inst(b, IR_VXOR, bt, avb, all1, ZEUS_IR_NONE);
                        uint32_t rv = (vty == bt) ? nvb : emit_inst(b, IR_VBITCAST, vty, nvb, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        (void)emit_inst(b, IR_VSTORE, IR_VOID, slot, rv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if (strcmp(vsuf, "andnot") == 0 && e->call.arg_count == 2u) {
                        /* (~a) & b */
                        ZeusIrType vty = vec_type_to_ir(e->type, b->target);
                        uint32_t ap = lower_expr(b, e->call.args[0]);
                        uint32_t bp = lower_expr(b, e->call.args[1]);
                        uint32_t av = emit_inst(b, IR_VLOAD, vty, ap, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t bv = emit_inst(b, IR_VLOAD, vty, bp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        ZeusIrType bt = zeus_ir_type_is_vec256(vty) ? IR_V32I8 : IR_V16I8;
                        uint32_t avb = (vty == bt) ? av : emit_inst(b, IR_VBITCAST, bt, av, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t bvb = (vty == bt) ? bv : emit_inst(b, IR_VBITCAST, bt, bv, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t ff = emit_const_i(b, IR_I8, 0xffu);
                        uint32_t all1 = emit_inst(b, IR_VSPLAT, bt, ff, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t nab = emit_inst(b, IR_VXOR, bt, avb, all1, ZEUS_IR_NONE);
                        uint32_t rvb = emit_inst(b, IR_VAND, bt, nab, bvb, ZEUS_IR_NONE);
                        uint32_t rv = (vty == bt) ? rvb : emit_inst(b, IR_VBITCAST, vty, rvb, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        (void)emit_inst(b, IR_VSTORE, IR_VOID, slot, rv, ZEUS_IR_NONE);
                        return slot;
                    }
                    if (e->call.arg_count == 2u) {
                        ZeusIrOp bop = IR_NOP;
                        bool is_uns = (e->type != NULL && e->type->base != NULL && e->type->base->is_unsigned);
                        if (strcmp(vsuf, "add") == 0)       { bop = IR_VADD; }
                        else if (strcmp(vsuf, "sub") == 0)  { bop = IR_VSUB; }
                        else if (strcmp(vsuf, "mul") == 0)  { bop = IR_VMUL; }
                        else if (strcmp(vsuf, "fdiv") == 0) { bop = IR_VFDIV; }
                        else if (strcmp(vsuf, "and") == 0)  { bop = IR_VAND; }
                        else if (strcmp(vsuf, "or") == 0)   { bop = IR_VOR; }
                        else if (strcmp(vsuf, "xor") == 0)  { bop = IR_VXOR; }
                        else if (strcmp(vsuf, "min") == 0)  { bop = is_uns ? IR_VUMIN : IR_VSMIN; }
                        else if (strcmp(vsuf, "max") == 0)  { bop = is_uns ? IR_VUMAX : IR_VSMAX; }
                        if (bop != IR_NOP) {
                            ZeusIrType vty = vec_type_to_ir(e->type, b->target);
                            uint32_t ap = lower_expr(b, e->call.args[0]);
                            uint32_t bp = lower_expr(b, e->call.args[1]);
                            uint32_t av = emit_inst(b, IR_VLOAD, vty, ap, ZEUS_IR_NONE, ZEUS_IR_NONE);
                            uint32_t bv = emit_inst(b, IR_VLOAD, vty, bp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                            uint32_t rv = emit_inst(b, bop, vty, av, bv, ZEUS_IR_NONE);
                            uint32_t slot = emit_alloca_entry(b, e->type->size, e->type->align);
                            (void)emit_inst(b, IR_VSTORE, IR_VOID, slot, rv, ZEUS_IR_NONE);
                            return slot;
                        }
                    }
                }
                if ((strncmp(cname, "__builtin_arm_crc32", 19u) == 0 ||
                     strncmp(cname, "__builtin_aarch64_crc32", 23u) == 0) &&
                    e->call.arg_count == 2u) {
                    const char *csuf = (cname[10] == 'a' && cname[11] == 'r')
                                           ? (cname + 19u)
                                           : (cname + 23u);
                    uint8_t sub = 0xffu;
                    if (strcmp(csuf, "b") == 0)       { sub = 0u; }
                    else if (strcmp(csuf, "h") == 0)  { sub = 1u; }
                    else if (strcmp(csuf, "w") == 0)  { sub = 2u; }
                    else if (strcmp(csuf, "d") == 0)  { sub = 3u; }
                    else if (strcmp(csuf, "cb") == 0) { sub = 4u; }
                    else if (strcmp(csuf, "ch") == 0) { sub = 5u; }
                    else if (strcmp(csuf, "cw") == 0) { sub = 6u; }
                    else if (strcmp(csuf, "cd") == 0) { sub = 7u; }
                    if (sub != 0xffu) {
                        ZeusType u32_ty, u64_ty;
                        memset(&u32_ty, 0, sizeof(u32_ty));
                        u32_ty.kind = TY_INT; u32_ty.is_unsigned = true; u32_ty.size = 4u; u32_ty.align = 4u;
                        memset(&u64_ty, 0, sizeof(u64_ty));
                        u64_ty.kind = TY_LLONG; u64_ty.is_unsigned = true; u64_ty.size = 8u; u64_ty.align = 8u;
                        uint32_t av = lower_expr(b, e->call.args[0]);
                        av = emit_convert(b, av, e->call.args[0]->type, &u32_ty);
                        uint32_t bv = lower_expr(b, e->call.args[1]);
                        bv = emit_convert(b, bv, e->call.args[1]->type,
                                          ((sub & 3u) == 3u) ? &u64_ty : &u32_ty);
                        uint32_t rv = emit_inst(b, IR_CRC32, IR_I32, av, bv, ZEUS_IR_NONE);
                        b->fn->insts[rv].cmp = sub;
                        return rv;
                    }
                }
                if (strcmp(cname, "__builtin_nanf") == 0) {
                    if (e->call.arg_count >= 1u) { (void)lower_expr(b, e->call.args[0]); }
                    uint32_t nan_bits = 0x7fc00000u;
                    float fv = 0.0f;
                    memcpy(&fv, &nan_bits, sizeof(fv));
                    return emit_const_f(b, IR_F32, (double)fv);
                }
                if ((strcmp(cname, "__builtin_fabs") == 0 ||
                     strcmp(cname, "__builtin_fabsl") == 0 ||
                     strcmp(cname, "__builtin_fabsf") == 0) &&
                    e->call.arg_count >= 1u) {
                    bool is_f32 = (strcmp(cname, "__builtin_fabsf") == 0);
                    ZeusIrType fty = is_f32 ? IR_F32 : IR_F64;
                    ZeusIrType ity = is_f32 ? IR_I32 : IR_I64;
                    uint64_t sz = is_f32 ? 4u : 8u;
                    uint64_t mask_v = is_f32 ? 0x7fffffffULL : 0x7fffffffffffffffULL;
                    uint32_t xv = lower_expr(b, e->call.args[0]);
                    ZeusType dbl_ty;
                    memset(&dbl_ty, 0, sizeof(dbl_ty));
                    dbl_ty.kind = TY_DOUBLE; dbl_ty.size = 8u; dbl_ty.align = 8u;
                    if (is_ldouble16(e->call.args[0]->type)) {
                        xv = emit_convert(b, xv, e->call.args[0]->type, &dbl_ty);
                    }
                    if (b->fn->insts[xv].type != fty) {
                        xv = emit_inst(b, is_f32 ? IR_FTRUNC : IR_FEXT, fty, xv, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    }
                    uint32_t slot = emit_alloca_entry(b, sz, (uint32_t)sz);
                    (void)emit_inst(b, IR_STORE, IR_VOID, slot, xv, ZEUS_IR_NONE);
                    uint32_t bits = emit_inst(b, IR_LOAD, ity, slot, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    uint32_t mask = emit_const_i(b, ity, mask_v);
                    uint32_t cleared = emit_inst(b, IR_AND, ity, bits, mask, ZEUS_IR_NONE);
                    (void)emit_inst(b, IR_STORE, IR_VOID, slot, cleared, ZEUS_IR_NONE);
                    uint32_t out_v = emit_inst(b, IR_LOAD, fty, slot, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    if (is_ldouble16(e->type)) {
                        return emit_convert(b, out_v, &dbl_ty, e->type);
                    }
                    return out_v;
                }
                if ((strcmp(cname, "__builtin_copysign") == 0 ||
                     strcmp(cname, "__builtin_copysignl") == 0 ||
                     strcmp(cname, "__builtin_copysignf") == 0) &&
                    e->call.arg_count >= 2u) {
                    bool is_f32 = (strcmp(cname, "__builtin_copysignf") == 0);
                    ZeusIrType fty = is_f32 ? IR_F32 : IR_F64;
                    ZeusIrType ity = is_f32 ? IR_I32 : IR_I64;
                    uint64_t sz = is_f32 ? 4u : 8u;
                    uint64_t mag_m = is_f32 ? 0x7fffffffULL : 0x7fffffffffffffffULL;
                    uint64_t sgn_m = is_f32 ? 0x80000000ULL : 0x8000000000000000ULL;
                    uint32_t xv = lower_expr(b, e->call.args[0]);
                    uint32_t yv = lower_expr(b, e->call.args[1]);
                    ZeusType dbl_ty;
                    memset(&dbl_ty, 0, sizeof(dbl_ty));
                    dbl_ty.kind = TY_DOUBLE; dbl_ty.size = 8u; dbl_ty.align = 8u;
                    if (is_ldouble16(e->call.args[0]->type)) {
                        xv = emit_convert(b, xv, e->call.args[0]->type, &dbl_ty);
                    }
                    if (is_ldouble16(e->call.args[1]->type)) {
                        yv = emit_convert(b, yv, e->call.args[1]->type, &dbl_ty);
                    }
                    if (b->fn->insts[xv].type != fty) {
                        xv = emit_inst(b, is_f32 ? IR_FTRUNC : IR_FEXT, fty, xv, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    }
                    if (b->fn->insts[yv].type != fty) {
                        yv = emit_inst(b, is_f32 ? IR_FTRUNC : IR_FEXT, fty, yv, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    }
                    uint32_t slot = emit_alloca_entry(b, sz, (uint32_t)sz);
                    (void)emit_inst(b, IR_STORE, IR_VOID, slot, xv, ZEUS_IR_NONE);
                    uint32_t bx = emit_inst(b, IR_LOAD, ity, slot, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    (void)emit_inst(b, IR_STORE, IR_VOID, slot, yv, ZEUS_IR_NONE);
                    uint32_t by = emit_inst(b, IR_LOAD, ity, slot, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    uint32_t mag = emit_inst(b, IR_AND, ity, bx, emit_const_i(b, ity, mag_m), ZEUS_IR_NONE);
                    uint32_t sgn = emit_inst(b, IR_AND, ity, by, emit_const_i(b, ity, sgn_m), ZEUS_IR_NONE);
                    uint32_t comb = emit_inst(b, IR_OR, ity, mag, sgn, ZEUS_IR_NONE);
                    (void)emit_inst(b, IR_STORE, IR_VOID, slot, comb, ZEUS_IR_NONE);
                    uint32_t out_v = emit_inst(b, IR_LOAD, fty, slot, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    if (is_ldouble16(e->type)) {
                        return emit_convert(b, out_v, &dbl_ty, e->type);
                    }
                    return out_v;
                }
                if (strcmp(cname, "__builtin_llabs") == 0 && e->call.arg_count >= 1u) {
                    uint32_t xv = lower_expr(b, e->call.args[0]);
                    if (b->fn->insts[xv].type != IR_I64) {
                        xv = emit_inst(b, IR_SEXT, IR_I64, xv, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    }
                    uint32_t sh = emit_const_i(b, IR_I64, 63u);
                    uint32_t m = emit_inst(b, IR_ASHR, IR_I64, xv, sh, ZEUS_IR_NONE);
                    uint32_t x = emit_inst(b, IR_XOR, IR_I64, xv, m, ZEUS_IR_NONE);
                    return emit_inst(b, IR_SUB, IR_I64, x, m, ZEUS_IR_NONE);
                }
                if ((strcmp(cname, "__builtin_ffs") == 0 ||
                     strcmp(cname, "__builtin_ffsl") == 0 ||
                     strcmp(cname, "__builtin_ffsll") == 0) &&
                    e->call.arg_count >= 1u) {
                    uint32_t v = lower_expr(b, e->call.args[0]);
                    bool is64 = (strstr(cname, "ll") != NULL) ||
                                (cname[strlen(cname) - 1u] == 'l' && b->target->long_size == 8u);
                    ZeusIrType op_ty = is64 ? IR_I64 : IR_I32;
                    ZeusIrType vty = b->fn->insts[v].type;
                    if (vty != op_ty) {
                        uint32_t sb = zeus_ir_type_bits(vty, b->target);
                        uint32_t db = zeus_ir_type_bits(op_ty, b->target);
                        v = emit_inst(b, db > sb ? IR_ZEXT : IR_TRUNC, op_ty, v, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    }
                    uint32_t zero = emit_const_i(b, op_ty, 0u);
                    uint32_t is_z = emit_icmp(b, IR_CMP_EQ, v, zero);
                    uint32_t ctz = emit_inst(b, IR_CTZ, IR_I32, v, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    uint32_t one32 = emit_const_i(b, IR_I32, 1u);
                    uint32_t plus1 = emit_inst(b, IR_ADD, IR_I32, ctz, one32, ZEUS_IR_NONE);
                    uint32_t z32 = emit_const_i(b, IR_I32, 0u);
                    return emit_inst(b, IR_SELECT, IR_I32, is_z, z32, plus1);
                }
                if ((strcmp(cname, "__builtin_signbit") == 0 ||
                     strcmp(cname, "__builtin_signbitf") == 0 ||
                     strcmp(cname, "__builtin_signbitl") == 0) &&
                    e->call.arg_count >= 1u) {
                    uint32_t xv = lower_expr(b, e->call.args[0]);
                    ZeusIrType xty = b->fn->insts[xv].type;
                    bool is_f32 = (xty == IR_F32);
                    ZeusIrType fty = is_f32 ? IR_F32 : IR_F64;
                    ZeusIrType ity = is_f32 ? IR_I32 : IR_I64;
                    uint64_t sz = is_f32 ? 4u : 8u;
                    if (xty != fty) {
                        xv = emit_inst(b, is_f32 ? IR_FTRUNC : IR_FEXT, fty, xv, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    }
                    uint32_t slot = emit_alloca_entry(b, sz, (uint32_t)sz);
                    (void)emit_inst(b, IR_STORE, IR_VOID, slot, xv, ZEUS_IR_NONE);
                    uint32_t bits = emit_inst(b, IR_LOAD, ity, slot, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    uint32_t sh = emit_const_i(b, ity, is_f32 ? 31u : 63u);
                    uint32_t s = emit_inst(b, IR_LSHR, ity, bits, sh, ZEUS_IR_NONE);
                    if (ity == IR_I64) {
                        s = emit_inst(b, IR_TRUNC, IR_I32, s, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    }
                    return s;
                }
                if (strcmp(cname, "__builtin_assume_aligned") == 0 && e->call.arg_count >= 1u) {
                    uint32_t p = lower_expr(b, e->call.args[0]);
                    for (uint32_t k = 1u; k < e->call.arg_count; k++) {
                        (void)lower_expr(b, e->call.args[k]);
                    }
                    return p;
                }
                if (strcmp(cname, "__builtin_return_address") == 0) {
                    if (e->call.arg_count >= 1u) { (void)lower_expr(b, e->call.args[0]); }
                    return emit_const_i(b, IR_PTR, 0u);
                }
                if ((strncmp(cname, "__builtin_rotateleft", 20u) == 0 ||
                     strncmp(cname, "__builtin_rotateright", 21u) == 0) &&
                    e->call.arg_count >= 2u) {
                    bool is_left = (cname[16] == 'l');
                    const char *ws = cname + (is_left ? 20 : 21);
                    uint32_t w = (strcmp(ws, "8") == 0) ? 8u :
                                 (strcmp(ws, "16") == 0) ? 16u :
                                 (strcmp(ws, "32") == 0) ? 32u :
                                 (strcmp(ws, "64") == 0) ? 64u : 0u;
                    if (w != 0u) {
                        ZeusIrType op_ty = (w == 64u) ? IR_I64 : IR_I32;
                        uint32_t xv = lower_expr(b, e->call.args[0]);
                        uint32_t sv = lower_expr(b, e->call.args[1]);
                        if (b->fn->insts[xv].type != op_ty) {
                            uint32_t sb = zeus_ir_type_bits(b->fn->insts[xv].type, b->target);
                            uint32_t db = zeus_ir_type_bits(op_ty, b->target);
                            xv = emit_inst(b, db > sb ? IR_ZEXT : IR_TRUNC, op_ty, xv, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        }
                        if (b->fn->insts[sv].type != op_ty) {
                            uint32_t sb = zeus_ir_type_bits(b->fn->insts[sv].type, b->target);
                            uint32_t db = zeus_ir_type_bits(op_ty, b->target);
                            sv = emit_inst(b, db > sb ? IR_ZEXT : IR_TRUNC, op_ty, sv, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        }
                        uint32_t sm = emit_inst(b, IR_AND, op_ty, sv, emit_const_i(b, op_ty, (uint64_t)(w - 1u)), ZEUS_IR_NONE);
                        if (w == 32u || w == 64u) {
                            uint32_t rot_amt = is_left
                                                   ? emit_inst(b, IR_AND, op_ty,
                                                               emit_inst(b, IR_SUB, op_ty, emit_const_i(b, op_ty, (uint64_t)w), sm, ZEUS_IR_NONE),
                                                               emit_const_i(b, op_ty, (uint64_t)(w - 1u)), ZEUS_IR_NONE)
                                                   : sm;
                            return emit_inst(b, IR_ROTR, op_ty, xv, rot_amt, ZEUS_IR_NONE);
                        }
                        uint32_t mask = emit_const_i(b, IR_I32, (UINT64_C(1) << w) - 1u);
                        uint32_t xm = emit_inst(b, IR_AND, IR_I32, xv, mask, ZEUS_IR_NONE);
                        uint32_t rem = emit_inst(b, IR_SUB, IR_I32, emit_const_i(b, IR_I32, (uint64_t)w), sm, ZEUS_IR_NONE);
                        uint32_t is_z = emit_icmp(b, IR_CMP_EQ, sm, emit_const_i(b, IR_I32, 0u));
                        uint32_t p1 = emit_inst(b, is_left ? IR_SHL : IR_LSHR, IR_I32, xm, sm, ZEUS_IR_NONE);
                        uint32_t p2 = emit_inst(b, is_left ? IR_LSHR : IR_SHL, IR_I32, xm, rem, ZEUS_IR_NONE);
                        uint32_t comb = emit_inst(b, IR_AND, IR_I32, emit_inst(b, IR_OR, IR_I32, p1, p2, ZEUS_IR_NONE), mask, ZEUS_IR_NONE);
                        uint32_t sel = emit_inst(b, IR_SELECT, IR_I32, is_z, xm, comb);
                        return emit_inst(b, IR_TRUNC, w == 8u ? IR_I8 : IR_I16, sel, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    }
                }
                if (strncmp(cname, "__builtin_bitreverse", 20u) == 0 && e->call.arg_count >= 1u) {
                    const char *ws = cname + 20;
                    uint32_t w = (strcmp(ws, "8") == 0) ? 8u :
                                 (strcmp(ws, "16") == 0) ? 16u :
                                 (strcmp(ws, "32") == 0) ? 32u :
                                 (strcmp(ws, "64") == 0) ? 64u : 0u;
                    if (w != 0u) {
                        ZeusIrType op_ty = (w == 64u) ? IR_I64 : IR_I32;
                        uint32_t x = lower_expr(b, e->call.args[0]);
                        if (b->fn->insts[x].type != op_ty) {
                            uint32_t sb = zeus_ir_type_bits(b->fn->insts[x].type, b->target);
                            uint32_t db = zeus_ir_type_bits(op_ty, b->target);
                            x = emit_inst(b, db > sb ? IR_ZEXT : IR_TRUNC, op_ty, x, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        }
                        if (w == 8u) {
                            x = emit_inst(b, IR_AND, IR_I32, x, emit_const_i(b, IR_I32, 0xffu), ZEUS_IR_NONE);
                        } else if (w == 16u) {
                            x = emit_inst(b, IR_AND, IR_I32, x, emit_const_i(b, IR_I32, 0xffffu), ZEUS_IR_NONE);
                        }
                        /* Portable SWAR bit reversal */
                        uint64_t m1 = (w == 64u) ? UINT64_C(0x5555555555555555) : 0x55555555u;
                        uint64_t m2 = (w == 64u) ? UINT64_C(0x3333333333333333) : 0x33333333u;
                        uint64_t m4 = (w == 64u) ? UINT64_C(0x0f0f0f0f0f0f0f0f) : 0x0f0f0f0fu;
                        uint32_t a1 = emit_inst(b, IR_AND, op_ty, emit_inst(b, IR_LSHR, op_ty, x, emit_const_i(b, op_ty, 1u), ZEUS_IR_NONE), emit_const_i(b, op_ty, m1), ZEUS_IR_NONE);
                        uint32_t b1 = emit_inst(b, IR_SHL, op_ty, emit_inst(b, IR_AND, op_ty, x, emit_const_i(b, op_ty, m1), ZEUS_IR_NONE), emit_const_i(b, op_ty, 1u), ZEUS_IR_NONE);
                        x = emit_inst(b, IR_OR, op_ty, a1, b1, ZEUS_IR_NONE);
                        uint32_t a2 = emit_inst(b, IR_AND, op_ty, emit_inst(b, IR_LSHR, op_ty, x, emit_const_i(b, op_ty, 2u), ZEUS_IR_NONE), emit_const_i(b, op_ty, m2), ZEUS_IR_NONE);
                        uint32_t b2 = emit_inst(b, IR_SHL, op_ty, emit_inst(b, IR_AND, op_ty, x, emit_const_i(b, op_ty, m2), ZEUS_IR_NONE), emit_const_i(b, op_ty, 2u), ZEUS_IR_NONE);
                        x = emit_inst(b, IR_OR, op_ty, a2, b2, ZEUS_IR_NONE);
                        uint32_t a4 = emit_inst(b, IR_AND, op_ty, emit_inst(b, IR_LSHR, op_ty, x, emit_const_i(b, op_ty, 4u), ZEUS_IR_NONE), emit_const_i(b, op_ty, m4), ZEUS_IR_NONE);
                        uint32_t b4 = emit_inst(b, IR_SHL, op_ty, emit_inst(b, IR_AND, op_ty, x, emit_const_i(b, op_ty, m4), ZEUS_IR_NONE), emit_const_i(b, op_ty, 4u), ZEUS_IR_NONE);
                        x = emit_inst(b, IR_OR, op_ty, a4, b4, ZEUS_IR_NONE);
                        if (w == 8u) {
                            return emit_inst(b, IR_TRUNC, IR_I8, x, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        }
                        if (w == 16u) {
                            uint32_t t16 = emit_inst(b, IR_TRUNC, IR_I16, x, ZEUS_IR_NONE, ZEUS_IR_NONE);
                            return emit_inst(b, IR_BSWAP, IR_I16, t16, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        }
                        return emit_inst(b, IR_BSWAP, op_ty, x, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    }
                }
                if ((strcmp(cname, "__builtin_parity") == 0 ||
                     strcmp(cname, "__builtin_parityl") == 0 ||
                     strcmp(cname, "__builtin_parityll") == 0) &&
                    e->call.arg_count >= 1u) {
                    uint32_t v = lower_expr(b, e->call.args[0]);
                    bool is64 = (strstr(cname, "ll") != NULL) ||
                                (cname[strlen(cname) - 1u] == 'l' && b->target->long_size == 8u);
                    ZeusIrType op_ty = is64 ? IR_I64 : IR_I32;
                    ZeusIrType vty = b->fn->insts[v].type;
                    if (vty != op_ty) {
                        uint32_t sb = zeus_ir_type_bits(vty, b->target);
                        uint32_t db = zeus_ir_type_bits(op_ty, b->target);
                        v = emit_inst(b, db > sb ? IR_ZEXT : IR_TRUNC, op_ty, v, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    }
                    uint32_t pc = emit_inst(b, IR_POPCNT, IR_I32, v, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    return emit_inst(b, IR_AND, IR_I32, pc, emit_const_i(b, IR_I32, 1u), ZEUS_IR_NONE);
                }
                if ((strcmp(cname, "__builtin_clrsb") == 0 ||
                     strcmp(cname, "__builtin_clrsbl") == 0 ||
                     strcmp(cname, "__builtin_clrsbll") == 0) &&
                    e->call.arg_count >= 1u) {
                    uint32_t v = lower_expr(b, e->call.args[0]);
                    bool is64 = (strstr(cname, "ll") != NULL) ||
                                (cname[strlen(cname) - 1u] == 'l' && b->target->long_size == 8u);
                    ZeusIrType op_ty = is64 ? IR_I64 : IR_I32;
                    uint32_t w = is64 ? 64u : 32u;
                    ZeusIrType vty = b->fn->insts[v].type;
                    if (vty != op_ty) {
                        uint32_t sb = zeus_ir_type_bits(vty, b->target);
                        uint32_t db = zeus_ir_type_bits(op_ty, b->target);
                        v = emit_inst(b, db > sb ? IR_SEXT : IR_TRUNC, op_ty, v, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    }
                    /* clrsb(x) = ((x ^ (x >> (w-1))) == 0) ? (w - 1) : (clz(x ^ (x >> (w-1))) - 1) */
                    uint32_t sm = emit_inst(b, IR_ASHR, op_ty, v, emit_const_i(b, op_ty, (uint64_t)(w - 1u)), ZEUS_IR_NONE);
                    uint32_t xr = emit_inst(b, IR_XOR, op_ty, v, sm, ZEUS_IR_NONE);
                    uint32_t is_z = emit_icmp(b, IR_CMP_EQ, xr, emit_const_i(b, op_ty, 0u));
                    uint32_t clz = emit_inst(b, IR_CLZ, IR_I32, xr, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    uint32_t cm1 = emit_inst(b, IR_SUB, IR_I32, clz, emit_const_i(b, IR_I32, 1u), ZEUS_IR_NONE);
                    return emit_inst(b, IR_SELECT, IR_I32, is_z, emit_const_i(b, IR_I32, (uint64_t)(w - 1u)), cm1);
                }
                if ((strcmp(cname, "__builtin_clzg") == 0 ||
                     strcmp(cname, "__builtin_ctzg") == 0) &&
                    e->call.arg_count >= 1u) {
                    bool is_clz = (cname[11] == 'l');
                    uint32_t v = lower_expr(b, e->call.args[0]);
                    const ZeusType *aty = e->call.args[0]->type;
                    uint32_t aw = (aty != NULL && aty->size > 0u) ? (uint32_t)(aty->size * 8u) : 32u;
                    ZeusIrType op_ty = (aw > 32u) ? IR_I64 : IR_I32;
                    uint32_t op_w = (op_ty == IR_I64) ? 64u : 32u;
                    ZeusIrType vty = b->fn->insts[v].type;
                    if (vty != op_ty) {
                        uint32_t sb = zeus_ir_type_bits(vty, b->target);
                        uint32_t db = zeus_ir_type_bits(op_ty, b->target);
                        v = emit_inst(b, db > sb ? IR_ZEXT : IR_TRUNC, op_ty, v, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    }
                    uint32_t res = emit_inst(b, is_clz ? IR_CLZ : IR_CTZ, IR_I32, v, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    if (is_clz && aw < op_w) {
                        res = emit_inst(b, IR_SUB, IR_I32, res, emit_const_i(b, IR_I32, (uint64_t)(op_w - aw)), ZEUS_IR_NONE);
                    }
                    if (e->call.arg_count >= 2u) {
                        uint32_t def_v = lower_expr(b, e->call.args[1]);
                        if (b->fn->insts[def_v].type != IR_I32) {
                            uint32_t sb = zeus_ir_type_bits(b->fn->insts[def_v].type, b->target);
                            def_v = emit_inst(b, 32u > sb ? IR_SEXT : IR_TRUNC, IR_I32, def_v, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        }
                        uint32_t is_z = emit_icmp(b, IR_CMP_EQ, v, emit_const_i(b, op_ty, 0u));
                        res = emit_inst(b, IR_SELECT, IR_I32, is_z, def_v, res);
                    }
                    return res;
                }
                /* _FORTIFY_SOURCE __builtin___*_chk shims -> lower directly to standard libc calls */
                if (strncmp(cname, "__builtin___", 12u) == 0 &&
                    strcmp(cname, "__builtin___clear_cache") != 0) {
                    const char *target_sym = NULL;
                    uint32_t drop_last = 0u;
                    uint32_t skip_idx = UINT32_MAX;
                    uint32_t skip_cnt = 0u;
                    bool is_var = false;
                    uint32_t fixed_n = 0u;
                    if (strcmp(cname, "__builtin___memcpy_chk") == 0) { target_sym = "memcpy"; drop_last = 1u; }
                    else if (strcmp(cname, "__builtin___memmove_chk") == 0) { target_sym = "memmove"; drop_last = 1u; }
                    else if (strcmp(cname, "__builtin___memset_chk") == 0) { target_sym = "memset"; drop_last = 1u; }
                    else if (strcmp(cname, "__builtin___strcpy_chk") == 0) { target_sym = "strcpy"; drop_last = 1u; }
                    else if (strcmp(cname, "__builtin___strncpy_chk") == 0) { target_sym = "strncpy"; drop_last = 1u; }
                    else if (strcmp(cname, "__builtin___strcat_chk") == 0) { target_sym = "strcat"; drop_last = 1u; }
                    else if (strcmp(cname, "__builtin___strncat_chk") == 0) { target_sym = "strncat"; drop_last = 1u; }
                    else if (strcmp(cname, "__builtin___stpcpy_chk") == 0) { target_sym = "stpcpy"; drop_last = 1u; }
                    else if (strcmp(cname, "__builtin___stpncpy_chk") == 0) { target_sym = "stpncpy"; drop_last = 1u; }
                    else if (strcmp(cname, "__builtin___sprintf_chk") == 0) { target_sym = "sprintf"; skip_idx = 1u; skip_cnt = 2u; is_var = true; fixed_n = 2u; }
                    else if (strcmp(cname, "__builtin___snprintf_chk") == 0) { target_sym = "snprintf"; skip_idx = 2u; skip_cnt = 2u; is_var = true; fixed_n = 3u; }
                    else if (strcmp(cname, "__builtin___vsprintf_chk") == 0) { target_sym = "vsprintf"; skip_idx = 1u; skip_cnt = 2u; }
                    else if (strcmp(cname, "__builtin___vsnprintf_chk") == 0) { target_sym = "vsnprintf"; skip_idx = 2u; skip_cnt = 2u; }
                    if (target_sym != NULL && e->call.arg_count > drop_last + skip_cnt) {
                        uint32_t keep_n = e->call.arg_count - drop_last - skip_cnt;
                        uint32_t *kvals = ZEUS_ARENA_NEW_ARRAY(b->arena, uint32_t, keep_n);
                        ZeusAbiType *kabis = ZEUS_ARENA_NEW_ARRAY(b->arena, ZeusAbiType, keep_n);
                        bool check_mem = (b->safec_mode && !b->safec_no_bounds &&
                                          keep_n >= 3u &&
                                          (strcmp(target_sym, "memcpy") == 0 ||
                                           strcmp(target_sym, "memmove") == 0 ||
                                           strcmp(target_sym, "memset") == 0));
                        if (check_mem && b->safec_in_unsafe_stmt) {
                            safec_mark_ir_unsafe_used(b);
                            check_mem = false;
                        }
                        ScWidePtr *kwides = check_mem
                            ? ZEUS_ARENA_NEW_ARRAY(b->arena, ScWidePtr, keep_n)
                            : NULL;
                        const ZeusExpr **kexprs = check_mem
                            ? ZEUS_ARENA_NEW_ARRAY(b->arena, const ZeusExpr *, keep_n)
                            : NULL;
                        uint32_t ki = 0u;
                        for (uint32_t ai = 0u; ai < e->call.arg_count; ai++) {
                            bool drop = (ai >= e->call.arg_count - drop_last) ||
                                        (skip_cnt > 0u && ai >= skip_idx && ai < skip_idx + skip_cnt);
                            uint32_t av = ZEUS_IR_NONE;
                            if (!drop && check_mem && ki < keep_n &&
                                e->call.args[ai]->type != NULL &&
                                e->call.args[ai]->type->kind == TY_PTR) {
                                lower_wide_ptr(b, e->call.args[ai], &kwides[ki]);
                                av = kwides[ki].ptr;
                            } else {
                                av = lower_expr(b, e->call.args[ai]);
                            }
                            if (!drop && ki < keep_n) {
                                kvals[ki] = av;
                                kabis[ki] = zeus_classify_abi_type(e->call.args[ai]->type, b->target);
                                if (kexprs != NULL) { kexprs[ki] = e->call.args[ai]; }
                                ki++;
                            }
                        }
                        if (check_mem) {
                            emit_safec_mem_call_checks(b, target_sym, kwides, kvals,
                                                       kexprs, keep_n, e->loc);
                        }
                        uint32_t ap = zeus_ir_alloc_arg_pool(b->fn, keep_n);
                        for (uint32_t ai = 0u; ai < keep_n; ai++) {
                            b->fn->arg_pool[ap + ai] = kvals[ai];
                        }
                        ZeusIrCallInfo *ci = ZEUS_ARENA_NEW(b->arena, ZeusIrCallInfo);
                        ci->arg_abis = kabis;
                        ci->ret_abi = zeus_classify_abi_type(e->type, b->target);
                        ci->is_variadic = is_var;
                        ci->fixed_arg_count = is_var ? fixed_n : keep_n;
                        ZeusIrInst *ins = ir_alloc_inst(b->fn, IR_CALL, ty);
                        ins->sym = zeus_intern(b->interner, target_sym);
                        ins->arg_start = ap;
                        ins->arg_count = keep_n;
                        ins->call_ret_ptr = ZEUS_IR_NONE;
                        ins->call = ci;
                        uint32_t id = ins->id;
                        ir_append_inst_b(b, id);
                        return id;
                    }
                }
                if ((strcmp(cname, "__builtin_clz") == 0 || strcmp(cname, "__builtin_clzl") == 0 ||
                     strcmp(cname, "__builtin_clzll") == 0 || strcmp(cname, "__builtin_ctz") == 0 ||
                     strcmp(cname, "__builtin_ctzl") == 0 || strcmp(cname, "__builtin_ctzll") == 0 ||
                     strcmp(cname, "__builtin_popcount") == 0 || strcmp(cname, "__builtin_popcountl") == 0 ||
                     strcmp(cname, "__builtin_popcountll") == 0 || strcmp(cname, "__builtin_bswap16") == 0 ||
                     strcmp(cname, "__builtin_bswap32") == 0 || strcmp(cname, "__builtin_bswap64") == 0 ||
                     (b->target->os == ZEUS_OS_DARWIN && b->target->arch == ZEUS_ARCH_ARM64 &&
                      (strcmp(cname, "_OSSwapInt16") == 0 || strcmp(cname, "_OSSwapInt32") == 0 ||
                       strcmp(cname, "_OSSwapInt64") == 0))) &&
                    e->call.arg_count >= 1u) {
                    uint32_t v = lower_expr(b, e->call.args[0]);
                    ZeusIrType vty = b->fn->insts[v].type;
                    ZeusIrType op_ty = IR_I32;
                    ZeusIrType res_ty = IR_I32;
                    ZeusIrOp iop = IR_CLZ;
                    if (strcmp(cname, "__builtin_bswap16") == 0 || strcmp(cname, "_OSSwapInt16") == 0) {
                        op_ty = IR_I16; res_ty = IR_I16; iop = IR_BSWAP;
                    } else if (strcmp(cname, "__builtin_bswap32") == 0 || strcmp(cname, "_OSSwapInt32") == 0) {
                        op_ty = IR_I32; res_ty = IR_I32; iop = IR_BSWAP;
                    } else if (strcmp(cname, "__builtin_bswap64") == 0 || strcmp(cname, "_OSSwapInt64") == 0) {
                        op_ty = IR_I64; res_ty = IR_I64; iop = IR_BSWAP;
                    } else {
                        bool is64 = (strstr(cname, "ll") != NULL) ||
                                    (cname[strlen(cname) - 1u] == 'l' && b->target->long_size == 8u);
                        op_ty = is64 ? IR_I64 : IR_I32;
                        if (strncmp(cname, "__builtin_ctz", 13u) == 0) { iop = IR_CTZ; }
                        else if (strncmp(cname, "__builtin_popcount", 18u) == 0) { iop = IR_POPCNT; }
                    }
                    if (vty != op_ty) {
                        uint32_t sb = zeus_ir_type_bits(vty, b->target);
                        uint32_t db = zeus_ir_type_bits(op_ty, b->target);
                        v = emit_inst(b, db > sb ? IR_ZEXT : IR_TRUNC, op_ty, v, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    }
                    return emit_inst(b, iop, res_ty, v, ZEUS_IR_NONE, ZEUS_IR_NONE);
                }
                if (strcmp(cname, "__umulh") == 0 && e->call.arg_count >= 2u) {
                    uint32_t a = lower_expr(b, e->call.args[0]);
                    uint32_t bv = lower_expr(b, e->call.args[1]);
                    if (b->fn->insts[a].type != IR_I64) {
                        a = emit_inst(b, IR_ZEXT, IR_I64, a, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    }
                    if (b->fn->insts[bv].type != IR_I64) {
                        bv = emit_inst(b, IR_ZEXT, IR_I64, bv, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    }
                    return emit_inst(b, IR_UMULH, IR_I64, a, bv, ZEUS_IR_NONE);
                }
                if (b->target->os == ZEUS_OS_WINDOWS && b->target->arch == ZEUS_ARCH_X86_64) {
                    if ((strcmp(cname, "__readgsbyte") == 0 ||
                         strcmp(cname, "__readgsword") == 0 ||
                         strcmp(cname, "__readgsdword") == 0 ||
                         strcmp(cname, "__readgsqword") == 0) &&
                        e->call.arg_count >= 1u) {
                        uint32_t off_v = lower_expr(b, e->call.args[0]);
                        ZeusIrType off_ty = (ZeusIrType)b->fn->insts[off_v].type;
                        if (off_ty == IR_I8 || off_ty == IR_I16) {
                            off_v = emit_inst(b, IR_ZEXT, IR_I32, off_v, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        }
                        ZeusIrType rty = IR_I8;
                        if (cname[8] == 'w') { rty = IR_I16; }
                        else if (cname[8] == 'd') { rty = IR_I32; }
                        else if (cname[8] == 'q') { rty = IR_I64; }
                        uint32_t res = emit_inst(b, IR_GS_LOAD, rty, off_v, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        if (rty != ty && zeus_ir_type_is_int(ty)) {
                            uint32_t rb = zeus_ir_type_bits(rty, b->target);
                            uint32_t tb = zeus_ir_type_bits(ty, b->target);
                            if (tb > rb) {
                                res = emit_inst(b, IR_ZEXT, ty, res, ZEUS_IR_NONE, ZEUS_IR_NONE);
                            } else if (tb < rb) {
                                res = emit_inst(b, IR_TRUNC, ty, res, ZEUS_IR_NONE, ZEUS_IR_NONE);
                            }
                        }
                        return res;
                    }
                    if ((strcmp(cname, "__stosb") == 0 ||
                         strcmp(cname, "__stosw") == 0 ||
                         strcmp(cname, "__stosd") == 0 ||
                         strcmp(cname, "__stosq") == 0) &&
                        e->call.arg_count >= 3u) {
                        uint32_t dst_v = lower_expr(b, e->call.args[0]);
                        uint32_t val_v = lower_expr(b, e->call.args[1]);
                        uint32_t cnt_v = lower_expr(b, e->call.args[2]);
                        ZeusIrType cnt_ty = (ZeusIrType)b->fn->insts[cnt_v].type;
                        if (cnt_ty != IR_I64) {
                            cnt_v = emit_inst(b, IR_ZEXT, IR_I64, cnt_v, ZEUS_IR_NONE, ZEUS_IR_NONE);
                        }
                        if (strcmp(cname, "__stosb") == 0) {
                            ZeusIrType vty = (ZeusIrType)b->fn->insts[val_v].type;
                            if (vty == IR_I64) {
                                val_v = emit_inst(b, IR_TRUNC, IR_I8, val_v, ZEUS_IR_NONE, ZEUS_IR_NONE);
                                val_v = emit_inst(b, IR_ZEXT, IR_I32, val_v, ZEUS_IR_NONE, ZEUS_IR_NONE);
                            } else if (vty == IR_I8 || vty == IR_I16) {
                                val_v = emit_inst(b, IR_ZEXT, IR_I32, val_v, ZEUS_IR_NONE, ZEUS_IR_NONE);
                            }
                            uint32_t ap = zeus_ir_alloc_arg_pool(b->fn, 3u);
                            b->fn->arg_pool[ap + 0u] = dst_v;
                            b->fn->arg_pool[ap + 1u] = val_v;
                            b->fn->arg_pool[ap + 2u] = cnt_v;
                            ZeusType int_ty;
                            memset(&int_ty, 0, sizeof(int_ty));
                            int_ty.kind = TY_INT;
                            int_ty.size = 4u;
                            int_ty.align = 4u;
                            ZeusIrCallInfo *ci = ZEUS_ARENA_NEW(b->arena, ZeusIrCallInfo);
                            ci->arg_abis = ZEUS_ARENA_NEW_ARRAY(b->arena, ZeusAbiType, 3u);
                            ci->arg_abis[0] = zeus_classify_abi_type(e->call.args[0]->type, b->target);
                            ci->arg_abis[1] = zeus_classify_abi_type(&int_ty, b->target);
                            ci->arg_abis[2] = zeus_classify_abi_type(e->call.args[2]->type, b->target);
                            ci->ret_abi = ci->arg_abis[0];
                            ci->fixed_arg_count = 3u;
                            ZeusIrInst *ins = ir_alloc_inst(b->fn, IR_CALL, IR_PTR);
                            ins->sym = zeus_intern(b->interner, "memset");
                            ins->arg_start = ap;
                            ins->arg_count = 3u;
                            ins->call_ret_ptr = ZEUS_IR_NONE;
                            ins->call = ci;
                            ir_append_inst_b(b, ins->id);
                        } else {
                            ZeusIrType ety = IR_I16;
                            uint64_t stride = 2u;
                            if (cname[6] == 'd') { ety = IR_I32; stride = 4u; }
                            else if (cname[6] == 'q') { ety = IR_I64; stride = 8u; }
                            ZeusIrType vty = (ZeusIrType)b->fn->insts[val_v].type;
                            if (vty != ety) {
                                uint32_t vb = zeus_ir_type_bits(vty, b->target);
                                uint32_t eb = zeus_ir_type_bits(ety, b->target);
                                if (eb > vb) {
                                    val_v = emit_inst(b, IR_ZEXT, ety, val_v, ZEUS_IR_NONE, ZEUS_IR_NONE);
                                } else if (eb < vb) {
                                    val_v = emit_inst(b, IR_TRUNC, ety, val_v, ZEUS_IR_NONE, ZEUS_IR_NONE);
                                }
                            }
                            uint32_t idx_slot = emit_alloca_entry(b, 8u, 8u);
                            uint32_t z64 = emit_const_i(b, IR_I64, 0u);
                            (void)emit_inst(b, IR_STORE, IR_VOID, idx_slot, z64, ZEUS_IR_NONE);
                            uint32_t hdr_bb = ir_new_block(b->fn);
                            uint32_t body_bb = ir_new_block(b->fn);
                            uint32_t done_bb = ir_new_block(b->fn);
                            (void)emit_inst(b, IR_JMP, IR_VOID, hdr_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);

                            b->cur_bb = hdr_bb;
                            uint32_t iv = emit_inst(b, IR_LOAD, IR_I64, idx_slot, ZEUS_IR_NONE, ZEUS_IR_NONE);
                            uint32_t cond = emit_icmp(b, IR_CMP_ULT, iv, cnt_v);
                            (void)emit_inst(b, IR_BR, IR_VOID, cond, body_bb, done_bb);

                            b->cur_bb = body_bb;
                            uint32_t base_i = emit_inst(b, IR_PTRTOINT, IR_I64, dst_v, ZEUS_IR_NONE, ZEUS_IR_NONE);
                            uint32_t off_b = emit_inst(b, IR_MUL, IR_I64, iv,
                                                       emit_const_i(b, IR_I64, stride), ZEUS_IR_NONE);
                            uint32_t addr_i = emit_inst(b, IR_ADD, IR_I64, base_i, off_b, ZEUS_IR_NONE);
                            uint32_t addr_p = emit_inst(b, IR_INTTOPTR, IR_PTR, addr_i, ZEUS_IR_NONE, ZEUS_IR_NONE);
                            (void)emit_inst(b, IR_STORE, IR_VOID, addr_p, val_v, ZEUS_IR_NONE);
                            uint32_t nxt = emit_inst(b, IR_ADD, IR_I64, iv,
                                                     emit_const_i(b, IR_I64, 1u), ZEUS_IR_NONE);
                            (void)emit_inst(b, IR_STORE, IR_VOID, idx_slot, nxt, ZEUS_IR_NONE);
                            (void)emit_inst(b, IR_JMP, IR_VOID, hdr_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);

                            b->cur_bb = done_bb;
                        }
                        return ZEUS_IR_NONE;
                    }
                }
            }

            /* Safe C zeroed malloc: lower malloc(sz) -> calloc(1, sz) */
            if (b->safec_mode && !b->safec_no_bounds &&
                e->call.callee->kind == EXPR_FUNC_REF &&
                e->call.callee->func_ref->name.ptr != NULL &&
                strcmp(e->call.callee->func_ref->name.ptr, "malloc") == 0 &&
                e->call.arg_count == 1u) {
                if (b->safec_in_unsafe_stmt) {
                    safec_mark_ir_unsafe_used(b);
                } else {
                    uint32_t sz_v = lower_expr(b, e->call.args[0]);
                    ZeusIrType sz_ir = b->fn->insts[sz_v].type;
                    uint32_t one = emit_const_i(b, sz_ir, 1u);
                    uint32_t ap = zeus_ir_alloc_arg_pool(b->fn, 2u);
                    b->fn->arg_pool[ap + 0u] = one;
                    b->fn->arg_pool[ap + 1u] = sz_v;
                    ZeusIrCallInfo *ci = ZEUS_ARENA_NEW(b->arena, ZeusIrCallInfo);
                    ci->arg_abis = ZEUS_ARENA_NEW_ARRAY(b->arena, ZeusAbiType, 2u);
                    ci->arg_abis[0] = zeus_classify_abi_type(e->call.args[0]->type, b->target);
                    ci->arg_abis[1] = ci->arg_abis[0];
                    ci->ret_abi = zeus_classify_abi_type(e->type, b->target);
                    ci->fixed_arg_count = 2u;
                    ZeusIrInst *ins = ir_alloc_inst(b->fn, IR_CALL, ty);
                    ins->sym = zeus_intern(b->interner, "calloc");
                    ins->arg_start = ap;
                    ins->arg_count = 2u;
                    ins->call_ret_ptr = ZEUS_IR_NONE;
                    ins->call = ci;
                    uint32_t id = ins->id;
                    ir_append_inst_b(b, id);
                    return id;
                }
            }

            return lower_call_general(b, e, ty, NULL);
        }

        case EXPR_LABEL_ADDR: {
            uint32_t lbb = get_or_create_label_bb(b, e->label_addr.name);
            ZeusStr lsym = make_label_addr_sym(b, b->cur_ast_fn_id, e->label_addr.name);
            b->fn->blocks[lbb].addr_sym = lsym;
            ZeusIrInst *ins = ir_alloc_inst(b->fn, IR_BLOCK_ADDR, IR_PTR);
            ins->sym = lsym;
            ins->arg_start = lbb;
            ins->arg_count = 0u;
            uint32_t id = ins->id;
            ir_append_inst_b(b, id);
            return id;
        }

        case EXPR_VA_ARG: {
            const ZeusExpr *ap = e->va_arg_expr.ap;
            uint32_t ap_addr = (ap->type->kind == TY_PTR && ap->type->base != NULL &&
                                ap->type->base->kind == TY_STRUCT)
                                   ? lower_expr(b, ap)
                                   : lower_lvalue_addr(b, ap);
            bool is_mv = is_mem_value(e->type);
            ZeusAbiType vabi = zeus_classify_abi_type(e->type, b->target);
            uint32_t pack_slot = ZEUS_IR_NONE;
            uint64_t va_meta = e->type->size;
            if (is_mv) {
                bool win_ptr_va = (b->target->abi == ZEUS_ABI_X86_64_WIN64 &&
                                   vabi.kind == ABI_STRUCT_REGS &&
                                   vabi.sysv_eb[0] == 2u && vabi.sysv_eb[1] == 3u);
                if ((vabi.kind == ABI_STRUCT_INDIRECT || win_ptr_va) &&
                    b->target->abi != ZEUS_ABI_X86_64_SYSV &&
                    !zeus_arch_is_wasm(b->target->arch)) {
                    /* ARM64 / Win64 / RV64: >16B struct passed by hidden 8-byte pointer in vararg slot */
                    va_meta = 8u;
                } else {
                    /* Inline in vararg area; bit 63 signals byval pointer return */
                    va_meta = e->type->size | (UINT64_C(1) << 63);
                    if (vabi.kind == ABI_STRUCT_HFA) {
                        uint64_t ek = vabi.hfa_is_f128 ? 3u : (vabi.hfa_is_f64 ? 2u : 1u);
                        va_meta |= (ek << 61) | ((uint64_t)vabi.hfa_count << 58);
                        if (b->target->abi == ZEUS_ABI_ARM64_LINUX &&
                            vabi.hfa_count >= 2u && !vabi.hfa_is_f128) {
                            pack_slot = emit_alloca_entry(b, e->type->size, e->type->align);
                        }
                    } else if (vabi.kind == ABI_X87_F80) {
                        va_meta |= (UINT64_C(3) << 61) | (UINT64_C(1) << 58);
                    } else if (b->target->abi == ZEUS_ABI_X86_64_SYSV) {
                        if (vabi.align >= 16u) {
                            va_meta |= (UINT64_C(3) << 61);
                        } else if (vabi.kind == ABI_STRUCT_REGS) {
                            /* Encode SysV eightbyte classes (0=none, 1=INT, 2=SSE) in bits 56..59 */
                            uint64_t n_sse = (vabi.sysv_eb[0] == 2u ? 1u : 0u) +
                                             (vabi.sysv_eb[1] == 2u ? 1u : 0u);
                            uint64_t n_int = (vabi.sysv_eb[0] == 1u ? 1u : 0u) +
                                             (vabi.sysv_eb[1] == 1u ? 1u : 0u);
                            if (n_sse > 0u && n_int == 0u) {
                                va_meta |= (UINT64_C(2) << 61) | (n_sse << 58);
                                if (n_sse == 2u) {
                                    pack_slot = emit_alloca_entry(b, 16u, 8u);
                                }
                            }
                        }
                    }
                    if (b->target->abi == ZEUS_ABI_RISCV64_LP64D && vabi.align >= 16u) {
                        va_meta |= (UINT64_C(1) << 57);
                    }
                }
            }
            ZeusIrInst *ins = ir_alloc_inst(b->fn, IR_VA_ARG, is_mv ? IR_PTR : ty);
            ins->a = ap_addr;
            ins->b = pack_slot;
            ins->imm_u64 = va_meta;
            uint32_t id = ins->id;
            ir_append_inst_b(b, id);
            return id;
        }

        case EXPR_SAFEC_TAKE: {
            const ZeusExpr *lv = e->safec_take.lval;
            uint32_t addr = lower_lvalue_addr(b, lv);
            bool is_handle = (lv->type != NULL && lv->type->kind != TY_PTR);
            ZeusIrType vty = is_handle ? ast_type_to_ir(lv->type) : IR_PTR;
            uint64_t reset_u64 = (lv->type != NULL && lv->type->safec != NULL &&
                                  lv->type->safec->is_owned_handle)
                                     ? (uint64_t)lv->type->safec->owned_sentinel
                                     : 0u;
            uint32_t old_val = emit_inst(b, IR_LOAD, vty, addr, ZEUS_IR_NONE, ZEUS_IR_NONE);
            uint32_t reset_val = emit_const_i(b, vty, reset_u64);
            (void)emit_inst(b, IR_STORE, IR_VOID, addr, reset_val, ZEUS_IR_NONE);
            if (!is_handle && b->safec_mode && lv->kind == EXPR_VAR && lv->var != NULL &&
                lv->var->static_global == NULL && b->local_lo_allocas != NULL &&
                lv->var->id < b->local_count && b->local_lo_allocas[lv->var->id] != ZEUS_IR_NONE) {
                uint32_t null_val = emit_const_i(b, IR_PTR, 0u);
                (void)emit_inst(b, IR_STORE, IR_VOID, b->local_lo_allocas[lv->var->id], null_val, ZEUS_IR_NONE);
                (void)emit_inst(b, IR_STORE, IR_VOID, b->local_hi_allocas[lv->var->id], null_val, ZEUS_IR_NONE);
            }
            return old_val;
        }

        case EXPR_SAFEC_INTRINSIC: {
            if (e->safec_intr.intr_kind == SC_INTR_COUNTED_BY_REF) {
                if (e->safec_intr.arg1 != NULL) {
                    return lower_lvalue_addr(b, e->safec_intr.arg1);
                }
                return emit_const_i(b, IR_PTR, 0u);
            }
            if (e->safec_intr.intr_kind == SC_INTR_MAKE_INTERFACE) {
                uint32_t vt = lower_expr(b, e->safec_intr.arg0);
                uint32_t ctx = lower_expr(b, e->safec_intr.arg1);
                const ZeusType *st = (e->type != NULL && e->type->canon != NULL)
                                         ? e->type->canon : e->type;
                uint64_t sz = (st != NULL && st->size > 0u) ? st->size : 16u;
                uint32_t al = (st != NULL && st->align > 0u) ? st->align : 8u;
                uint32_t slot = emit_alloca_entry(b, sz, al);
                uint64_t off0 = (st != NULL && st->fields != NULL) ? st->fields->offset : 0u;
                uint64_t off1 = (st != NULL && st->fields != NULL && st->fields->next != NULL)
                                    ? st->fields->next->offset : (uint64_t)b->target->ptr_size;
                (void)emit_inst(b, IR_STORE, IR_VOID, emit_ptr_offset(b, slot, off0), vt, ZEUS_IR_NONE);
                (void)emit_inst(b, IR_STORE, IR_VOID, emit_ptr_offset(b, slot, off1), ctx, ZEUS_IR_NONE);
                return slot;
            }
            if (b->safec_mode && !b->safec_no_bounds &&
                (e->safec_intr.intr_kind == SC_INTR_NT_TO_INDEXABLE ||
                 e->safec_intr.intr_kind == SC_INTR_UNSAFE_NT_TO_INDEXABLE)) {
                if (b->safec_in_unsafe_stmt) {
                    safec_mark_ir_unsafe_used(b);
                } else {
                    ScWidePtr w;
                    lower_wide_ptr(b, e->safec_intr.arg0, &w);
                    if (w.has_bounds) {
                        (void)emit_safec_nt_scan(b, &w, e->loc);
                    }
                    return w.ptr;
                }
            }
            uint32_t v = lower_expr(b, e->safec_intr.arg0);
            if (e->safec_intr.arg1 != NULL) { (void)lower_expr(b, e->safec_intr.arg1); }
            if (e->safec_intr.arg2 != NULL) { (void)lower_expr(b, e->safec_intr.arg2); }
            ZeusIrType src_ty = ast_type_to_ir(e->safec_intr.arg0->type);
            if (src_ty != IR_PTR && zeus_ir_type_is_int(src_ty)) {
                return emit_inst(b, IR_INTTOPTR, IR_PTR, v, ZEUS_IR_NONE, ZEUS_IR_NONE);
            }
            return v;
        }
    }

    ZEUS_UNREACHABLE();
}

typedef struct SwitchArm {
    int64_t sval;
    uint64_t uval;
    uint32_t bb;
} SwitchArm;

static int cmp_switch_arm_signed(const void *pa, const void *pb) {
    const SwitchArm *a = (const SwitchArm *)pa;
    const SwitchArm *b = (const SwitchArm *)pb;
    if (a->sval < b->sval) { return -1; }
    if (a->sval > b->sval) { return 1; }
    return 0;
}

static int cmp_switch_arm_unsigned(const void *pa, const void *pb) {
    const SwitchArm *a = (const SwitchArm *)pa;
    const SwitchArm *b = (const SwitchArm *)pb;
    if (a->uval < b->uval) { return -1; }
    if (a->uval > b->uval) { return 1; }
    return 0;
}

typedef struct SwitchCluster {
    uint32_t lo;
    uint32_t hi;
    bool is_jtable;
} SwitchCluster;

static void emit_switch_jtable(IrBuilder *b, uint32_t cond_v, ZeusIrType cond_ty, bool is_unsigned,
                               const SwitchArm *arms, uint32_t lo, uint32_t hi,
                               uint32_t default_bb) {
    uint64_t min_u = is_unsigned ? arms[lo].uval : (uint64_t)arms[lo].sval;
    uint64_t max_u = is_unsigned ? arms[hi - 1u].uval : (uint64_t)arms[hi - 1u].sval;
    uint32_t span = (uint32_t)(max_u - min_u + 1u);
    uint32_t start = zeus_ir_alloc_arg_pool(b->fn, span);
    for (uint32_t k = 0u; k < span; k++) {
        b->fn->arg_pool[start + k] = default_bb;
    }
    for (uint32_t i = lo; i < hi; i++) {
        uint64_t av = is_unsigned ? arms[i].uval : (uint64_t)arms[i].sval;
        uint32_t slot = (uint32_t)(av - min_u);
        b->fn->arg_pool[start + slot] = arms[i].bb;
    }
    ZeusIrInst *sw = ir_alloc_inst(b->fn, IR_SWITCH, IR_VOID);
    sw->a = cond_v;
    sw->b = default_bb;
    sw->imm_u64 = (cond_ty == IR_I32) ? (min_u & UINT32_MAX) : min_u;
    sw->arg_start = start;
    sw->arg_count = span;
    uint32_t sw_id = sw->id;
    ir_append_inst_b(b, sw_id);
}

static void emit_switch_clusters(IrBuilder *b, uint32_t cond_v, ZeusIrType cond_ty, bool is_unsigned,
                                 const SwitchArm *arms, const SwitchCluster *clusters,
                                 uint32_t clo, uint32_t chi, uint32_t default_bb) {
    if (clo >= chi) {
        (void)emit_inst(b, IR_JMP, IR_VOID, default_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);
        return;
    }
    if (chi - clo == 1u) {
        const SwitchCluster *cl = &clusters[clo];
        if (cl->is_jtable) {
            emit_switch_jtable(b, cond_v, cond_ty, is_unsigned, arms, cl->lo, cl->hi, default_bb);
        } else {
            for (uint32_t i = cl->lo; i < cl->hi; i++) {
                uint32_t next_bb = (i + 1u < cl->hi) ? ir_new_block(b->fn) : default_bb;
                uint32_t cval = emit_const_i(b, cond_ty, arms[i].uval);
                uint32_t eq = emit_icmp(b, IR_CMP_EQ, cond_v, cval);
                (void)emit_inst(b, IR_BR, IR_VOID, eq, arms[i].bb, next_bb);
                if (i + 1u < cl->hi) { b->cur_bb = next_bb; }
            }
        }
        return;
    }
    bool any_jt = false;
    for (uint32_t k = clo; k < chi; k++) {
        if (clusters[k].is_jtable) { any_jt = true; break; }
    }
    if (!any_jt && chi - clo <= 3u) {
        for (uint32_t k = clo; k < chi; k++) {
            uint32_t ai = clusters[k].lo;
            uint32_t next_bb = (k + 1u < chi) ? ir_new_block(b->fn) : default_bb;
            uint32_t cval = emit_const_i(b, cond_ty, arms[ai].uval);
            uint32_t eq = emit_icmp(b, IR_CMP_EQ, cond_v, cval);
            (void)emit_inst(b, IR_BR, IR_VOID, eq, arms[ai].bb, next_bb);
            if (k + 1u < chi) { b->cur_bb = next_bb; }
        }
        return;
    }

    /* Pick the weighted-median cluster by case count (preferring the largest dense
     * jump-table cluster at the root over 1-case outliers!). */
    uint32_t total_w = 0u;
    for (uint32_t k = clo; k < chi; k++) {
        total_w += (clusters[k].hi - clusters[k].lo);
    }
    uint32_t mid = clo + (chi - clo) / 2u;
    uint32_t acc_w = 0u;
    for (uint32_t k = clo; k < chi; k++) {
        acc_w += (clusters[k].hi - clusters[k].lo);
        if (acc_w * 2u >= total_w) {
            mid = k;
            break;
        }
    }
    const SwitchCluster *mc = &clusters[mid];
    if (!mc->is_jtable && mc->hi == mc->lo + 1u) {
        uint32_t ai = mc->lo;
        uint32_t ne_bb = ir_new_block(b->fn);
        uint32_t cval = emit_const_i(b, cond_ty, arms[ai].uval);
        uint32_t eq = emit_icmp(b, IR_CMP_EQ, cond_v, cval);
        (void)emit_inst(b, IR_BR, IR_VOID, eq, arms[ai].bb, ne_bb);

        b->cur_bb = ne_bb;
        uint32_t left_bb = (mid > clo) ? ir_new_block(b->fn) : default_bb;
        uint32_t right_bb = (mid + 1u < chi) ? ir_new_block(b->fn) : default_bb;
        uint32_t lt = emit_icmp(b, is_unsigned ? IR_CMP_ULT : IR_CMP_SLT, cond_v, cval);
        (void)emit_inst(b, IR_BR, IR_VOID, lt, left_bb, right_bb);

        if (mid > clo) {
            b->cur_bb = left_bb;
            emit_switch_clusters(b, cond_v, cond_ty, is_unsigned, arms, clusters, clo, mid, default_bb);
        }
        if (mid + 1u < chi) {
            b->cur_bb = right_bb;
            emit_switch_clusters(b, cond_v, cond_ty, is_unsigned, arms, clusters, mid + 1u, chi, default_bb);
        }
        return;
    }

    /* Jump-table cluster at mid: branch < min -> left, > max -> right, else IR_SWITCH */
    uint32_t left_bb = (mid > clo) ? ir_new_block(b->fn) : default_bb;
    uint32_t ge_bb = ir_new_block(b->fn);
    uint32_t min_c = emit_const_i(b, cond_ty, arms[mc->lo].uval);
    uint32_t lt = emit_icmp(b, is_unsigned ? IR_CMP_ULT : IR_CMP_SLT, cond_v, min_c);
    (void)emit_inst(b, IR_BR, IR_VOID, lt, left_bb, ge_bb);

    b->cur_bb = ge_bb;
    if (mid + 1u < chi) {
        uint32_t right_bb = ir_new_block(b->fn);
        uint32_t jt_bb = ir_new_block(b->fn);
        uint32_t max_c = emit_const_i(b, cond_ty, arms[mc->hi - 1u].uval);
        uint32_t gt = emit_icmp(b, is_unsigned ? IR_CMP_UGT : IR_CMP_SGT, cond_v, max_c);
        (void)emit_inst(b, IR_BR, IR_VOID, gt, right_bb, jt_bb);

        b->cur_bb = jt_bb;
        emit_switch_jtable(b, cond_v, cond_ty, is_unsigned, arms, mc->lo, mc->hi, default_bb);

        b->cur_bb = right_bb;
        emit_switch_clusters(b, cond_v, cond_ty, is_unsigned, arms, clusters, mid + 1u, chi, default_bb);
    } else {
        emit_switch_jtable(b, cond_v, cond_ty, is_unsigned, arms, mc->lo, mc->hi, default_bb);
    }

    if (mid > clo) {
        b->cur_bb = left_bb;
        emit_switch_clusters(b, cond_v, cond_ty, is_unsigned, arms, clusters, clo, mid, default_bb);
    }
}

static uint8_t expr_branch_hint(const ZeusExpr *e) {
    if (e == NULL) { return 0u; }
    if (e->expect_hint != 0u) { return e->expect_hint; }
    if (e->kind == EXPR_CAST) { return expr_branch_hint(e->cast.operand); }
    if (e->kind == EXPR_UNARY && e->unary.op == UN_LOGNOT) {
        uint8_t h = expr_branch_hint(e->unary.operand);
        return (h == 1u) ? 2u : ((h == 2u) ? 1u : 0u);
    }
    if (e->kind == EXPR_BINARY && (e->binary.op == BIN_NE || e->binary.op == BIN_EQ)) {
        const ZeusExpr *l = e->binary.lhs;
        const ZeusExpr *r = e->binary.rhs;
        if (r != NULL && r->kind == EXPR_INT_LIT && r->int_val == 0u) {
            uint8_t h = expr_branch_hint(l);
            if (h != 0u) {
                return (e->binary.op == BIN_NE) ? h : ((h == 1u) ? 2u : 1u);
            }
        }
        if (l != NULL && l->kind == EXPR_INT_LIT && l->int_val == 0u) {
            uint8_t h = expr_branch_hint(r);
            if (h != 0u) {
                return (e->binary.op == BIN_NE) ? h : ((h == 1u) ? 2u : 1u);
            }
        }
    }
    return 0u;
}

static uint32_t emit_br_hinted(IrBuilder *b, uint32_t cond_v, uint32_t then_bb,
                               uint32_t else_bb, uint8_t hint) {
    uint32_t br_id = emit_inst(b, IR_BR, IR_VOID, cond_v, then_bb, else_bb);
    if (hint != 0u && br_id < b->fn->inst_count) {
        b->fn->insts[br_id].cmp = hint;
    }
    return br_id;
}

static bool stmt_has_reachable_label(const ZeusStmt *st) {
    if (st == NULL) {
        return false;
    }
    switch (st->kind) {
        case STMT_LABEL:
        case STMT_CASE:
        case STMT_DEFAULT:
            return true;
        case STMT_BLOCK:
            for (const ZeusStmt *c = st->block.first; c != NULL; c = c->next) {
                if (stmt_has_reachable_label(c)) { return true; }
            }
            return false;
        case STMT_IF: {
            const ZeusStmt *cur_if = st;
            for (;;) {
                if (stmt_has_reachable_label(cur_if->if_stmt.then_stmt)) { return true; }
                const ZeusStmt *els = cur_if->if_stmt.else_stmt;
                if (els == NULL) { return false; }
                if (els->kind == STMT_IF && els->next == NULL) {
                    cur_if = els;
                    continue;
                }
                return stmt_has_reachable_label(els);
            }
        }
        case STMT_WHILE:
        case STMT_DO_WHILE:
            return stmt_has_reachable_label(st->loop.body);
        case STMT_FOR:
            return stmt_has_reachable_label(st->for_stmt.body);
        case STMT_SWITCH:
            return stmt_has_reachable_label(st->switch_stmt.body);
        default:
            return false;
    }
}

static void lower_stmt_body(IrBuilder *b, const ZeusStmt *st);

static void lower_stmt(IrBuilder *b, const ZeusStmt *st) {
    if (st == NULL) {
        return;
    }
    bool saved_u = b->safec_in_unsafe_stmt;
    uint32_t saved_uid = b->safec_unsafe_region_id;
    if ((st->safec_flags & SC_STMT_UNSAFE) != 0u) {
        b->safec_in_unsafe_stmt = true;
        if (st->unsafe_region_id != UINT32_MAX) {
            b->safec_unsafe_region_id = st->unsafe_region_id;
        }
    }
    lower_stmt_body(b, st);
    b->safec_in_unsafe_stmt = saved_u;
    b->safec_unsafe_region_id = saved_uid;
}

static void lower_stmt_body(IrBuilder *b, const ZeusStmt *st) {
    if (st->loc.line != 0u) {
        b->cur_line = st->loc.line;
    }
    if ((b->safec_mode || b->ubsan_flags != 0u) && st->loc.filename != NULL && st->loc.filename[0] != '\0') {
        b->cur_file = st->loc.filename;
    }

    if (st->kind == STMT_LABEL) {
        uint32_t lbb = get_or_create_label_bb(b, st->label_stmt.name);
        if (!ir_block_terminated(b->fn, b->cur_bb)) {
            (void)emit_inst(b, IR_JMP, IR_VOID, lbb, ZEUS_IR_NONE, ZEUS_IR_NONE);
        }
        b->cur_bb = lbb;
        lower_stmt(b, st->label_stmt.body);
        return;
    }
    if (st->kind == STMT_CASE || st->kind == STMT_DEFAULT) {
        uint32_t cbb = find_case_bb(b, st);
        ZEUS_ASSERT(cbb != ZEUS_IR_NONE);
        if (!ir_block_terminated(b->fn, b->cur_bb)) {
            (void)emit_inst(b, IR_JMP, IR_VOID, cbb, ZEUS_IR_NONE, ZEUS_IR_NONE);
        }
        b->cur_bb = cbb;
        lower_stmt(b, st->case_stmt.body);
        return;
    }

    if (ir_block_terminated(b->fn, b->cur_bb)) {
        if (st->kind == STMT_BLOCK) {
            for (const ZeusStmt *c = st->block.first; c != NULL; c = c->next) {
                lower_stmt(b, c);
            }
            return;
        }
        if (!stmt_has_reachable_label(st)) {
            return;
        }
        /* Statement contains a label/case target reachable via goto or switch (e.g.
         * goto into loop / Duff's device): resume in a fresh unreachable entry block
         * so full loop backedges, break/continue targets, and switch maps are built. */
        b->cur_bb = ir_new_block(b->fn);
    }

    switch (st->kind) {
        case STMT_EMPTY:
            break;

        case STMT_ASM_BARRIER: {
            uint32_t fid = emit_inst(b, IR_FENCE, IR_VOID, ZEUS_IR_NONE, ZEUS_IR_NONE, ZEUS_IR_NONE);
            if (st->asm_barrier.kind == 1u) {
                b->fn->insts[fid].cmp = (uint8_t)IR_MO_SEQ_CST;
                b->fn->insts[fid].imm_u64 = 0u; /* hardware full memory barrier */
            } else if (st->asm_barrier.kind == 2u) {
                b->fn->insts[fid].cmp = (uint8_t)IR_MO_RELAXED;
                b->fn->insts[fid].imm_u64 = 2u; /* cpu yield / pause hint + compiler barrier */
            } else {
                b->fn->insts[fid].cmp = (uint8_t)IR_MO_SEQ_CST;
                b->fn->insts[fid].imm_u64 = 1u; /* compiler-only memory barrier */
            }
            break;
        }

        case STMT_ASM_CPUID: {
            ZeusType u32_ty;
            memset(&u32_ty, 0, sizeof(u32_ty));
            u32_ty.kind = TY_INT;
            u32_ty.size = 4u;
            u32_ty.align = 4u;
            u32_ty.is_unsigned = true;
            uint32_t buf_a = emit_alloca_entry(b, 16u, 4u);
            uint32_t leaf = (st->asm_cpuid != NULL && st->asm_cpuid->in_eax != NULL)
                                ? emit_convert(b, lower_expr(b, st->asm_cpuid->in_eax),
                                               st->asm_cpuid->in_eax->type, &u32_ty)
                                : emit_const_i(b, IR_I32, 0u);
            uint32_t subleaf = (st->asm_cpuid != NULL && st->asm_cpuid->in_ecx != NULL)
                                   ? emit_convert(b, lower_expr(b, st->asm_cpuid->in_ecx),
                                                  st->asm_cpuid->in_ecx->type, &u32_ty)
                                   : emit_const_i(b, IR_I32, 0u);
            (void)emit_inst(b, IR_CPUID, IR_VOID, buf_a, leaf, subleaf);
            const ZeusExpr *outs[4] = {
                st->asm_cpuid != NULL ? st->asm_cpuid->out_eax : NULL,
                st->asm_cpuid != NULL ? st->asm_cpuid->out_ebx : NULL,
                st->asm_cpuid != NULL ? st->asm_cpuid->out_ecx : NULL,
                st->asm_cpuid != NULL ? st->asm_cpuid->out_edx : NULL
            };
            for (uint32_t i = 0u; i < 4u; i++) {
                if (outs[i] == NULL || outs[i]->type == NULL) { continue; }
                uint32_t src_p = emit_ptr_offset(b, buf_a, (uint64_t)(i * 4u));
                uint32_t v32 = emit_inst(b, IR_LOAD, IR_I32, src_p, ZEUS_IR_NONE, ZEUS_IR_NONE);
                uint32_t cv = emit_convert(b, v32, &u32_ty, outs[i]->type);
                uint32_t dst_p = lower_lvalue_addr(b, outs[i]);
                (void)emit_inst(b, IR_STORE, IR_VOID, dst_p, cv, ZEUS_IR_NONE);
            }
            break;
        }

        case STMT_EXPR:
            (void)lower_expr(b, st->expr);
            break;

        case STMT_BLOCK: {
            for (const ZeusStmt *c = st->block.first; c != NULL; c = c->next) {
                lower_stmt(b, c);
            }
            break;
        }

        case STMT_VAR_DECL: {
            ZeusVar *var = st->var_decl.var;
            uint32_t slot = b->local_allocas[var->id];
            if (slot == ZEUS_IR_NONE) {
                slot = emit_alloca_entry(b, var->type->size, var->type->align);
                b->local_allocas[var->id] = slot;
            }
            bool is_wide = (b->safec_mode && b->local_lo_allocas != NULL &&
                            var->id < b->local_count && b->local_lo_allocas[var->id] != ZEUS_IR_NONE);
            if (st->var_decl.init != NULL) {
                const ZeusExpr *wide_init_expr = NULL;
                if (is_wide) {
                    if (st->var_decl.init->kind == INIT_EXPR && st->var_decl.init->expr != NULL) {
                        wide_init_expr = st->var_decl.init->expr;
                    } else if (st->var_decl.init->kind == INIT_LIST &&
                               st->var_decl.init->items != NULL &&
                               st->var_decl.init->items->next == NULL &&
                               st->var_decl.init->items->value != NULL &&
                               st->var_decl.init->items->value->kind == INIT_EXPR &&
                               st->var_decl.init->items->value->expr != NULL) {
                        wide_init_expr = st->var_decl.init->items->value->expr;
                    }
                }
                if (wide_init_expr != NULL) {
                    ScWidePtr w;
                    lower_wide_ptr(b, wide_init_expr, &w);
                    safec_narrow_var_bounds(b, var, &w, wide_init_expr->type, st->loc);
                    uint32_t st_id = emit_inst(b, IR_STORE, IR_VOID, slot, w.ptr, ZEUS_IR_NONE);
                    if (var->type->is_volatile) { b->fn->insts[st_id].is_volatile = true; }
                    (void)emit_inst(b, IR_STORE, IR_VOID, b->local_lo_allocas[var->id], w.lo, ZEUS_IR_NONE);
                    (void)emit_inst(b, IR_STORE, IR_VOID, b->local_hi_allocas[var->id], w.hi, ZEUS_IR_NONE);
                } else {
                    lower_init_to_addr(b, slot, st->var_decl.init);
                    if (is_wide) {
                        uint32_t z = emit_const_i(b, IR_PTR, 0u);
                        (void)emit_inst(b, IR_STORE, IR_VOID, b->local_lo_allocas[var->id], z, ZEUS_IR_NONE);
                        (void)emit_inst(b, IR_STORE, IR_VOID, b->local_hi_allocas[var->id], z, ZEUS_IR_NONE);
                    }
                }
            } else if (b->safec_mode) {
                /* Safe C defense-in-depth: zero-initialize uninitialized locals */
                emit_zero_mem(b, slot, var->type->size);
                if (is_wide) {
                    uint32_t z = emit_const_i(b, IR_PTR, 0u);
                    (void)emit_inst(b, IR_STORE, IR_VOID, b->local_lo_allocas[var->id], z, ZEUS_IR_NONE);
                    (void)emit_inst(b, IR_STORE, IR_VOID, b->local_hi_allocas[var->id], z, ZEUS_IR_NONE);
                }
            }
            break;
        }

        case STMT_RETURN: {
            uint32_t v = ZEUS_IR_NONE;
            if (st->ret.value != NULL) {
                v = lower_expr(b, st->ret.value);
            }
            emit_cyg_profile_call(b, "__cyg_profile_func_exit");
            (void)emit_inst(b, IR_RET, IR_VOID, v, ZEUS_IR_NONE, ZEUS_IR_NONE);
            break;
        }

        case STMT_GOTO: {
            uint32_t lbb = get_or_create_label_bb(b, st->goto_stmt.target);
            (void)emit_inst(b, IR_JMP, IR_VOID, lbb, ZEUS_IR_NONE, ZEUS_IR_NONE);
            break;
        }

        case STMT_GOTO_EXPR: {
            uint32_t tv = lower_expr(b, st->goto_expr.target);
            if (b->fn->insts[tv].type != IR_PTR) {
                tv = emit_inst(b, IR_INTTOPTR, IR_PTR, tv, ZEUS_IR_NONE, ZEUS_IR_NONE);
            }
            (void)emit_inst(b, IR_INDIRECT_BR, IR_VOID, tv, ZEUS_IR_NONE, ZEUS_IR_NONE);
            break;
        }

        case STMT_BREAK: {
            if (b->loop_depth == 0u) {
                zeus_diag_emit(b->diags, ZEUS_DIAG_ERROR, st->loc, "'break' outside loop or switch");
                b->had_error = true;
                break;
            }
            uint32_t target = b->loop_stack[b->loop_depth - 1u].break_bb;
            (void)emit_inst(b, IR_JMP, IR_VOID, target, ZEUS_IR_NONE, ZEUS_IR_NONE);
            break;
        }

        case STMT_CONTINUE: {
            if (b->loop_depth == 0u ||
                b->loop_stack[b->loop_depth - 1u].continue_bb == ZEUS_IR_NONE) {
                zeus_diag_emit(b->diags, ZEUS_DIAG_ERROR, st->loc, "'continue' outside loop");
                b->had_error = true;
                break;
            }
            uint32_t target = b->loop_stack[b->loop_depth - 1u].continue_bb;
            (void)emit_inst(b, IR_JMP, IR_VOID, target, ZEUS_IR_NONE, ZEUS_IR_NONE);
            break;
        }

        case STMT_SWITCH: {
            uint32_t cond_v = lower_expr(b, st->switch_stmt.cond);
            ZeusIrType cond_ty = b->fn->insts[cond_v].type;
            bool is_unsigned = st->switch_stmt.cond->type->is_unsigned;
            uint32_t exit_bb = ir_new_block(b->fn);
            uint32_t default_bb = exit_bb;

            uint32_t case_cnt = 0u;
            for (const ZeusSwitchCase *sc = st->switch_stmt.cases; sc != NULL; sc = sc->next) {
                uint32_t cbb = ir_new_block(b->fn);
                insert_case_bb(b, sc->case_stmt, cbb);
                if (sc->is_default) {
                    default_bb = cbb;
                } else {
                    case_cnt++;
                }
            }
            if (is_int128(st->switch_stmt.cond->type)) {
                uint32_t lo = ZEUS_IR_NONE, hi = ZEUS_IR_NONE;
                i128_load_pair(b, cond_v, &lo, &hi);
                uint32_t expected_hi = is_unsigned
                                           ? emit_const_i(b, IR_I64, 0u)
                                           : emit_inst(b, IR_ASHR, IR_I64, lo,
                                                       emit_const_i(b, IR_I64, 63u), ZEUS_IR_NONE);
                uint32_t hi_ok = emit_icmp(b, IR_CMP_EQ, hi, expected_hi);
                uint32_t dispatch_bb = ir_new_block(b->fn);
                (void)emit_inst(b, IR_BR, IR_VOID, hi_ok, dispatch_bb, default_bb);
                b->cur_bb = dispatch_bb;
                cond_v = lo;
                cond_ty = IR_I64;
            }

            if (case_cnt >= 5u && (cond_ty == IR_I32 || cond_ty == IR_I64)) {
                SwitchArm *arms = ZEUS_ARENA_NEW_ARRAY(b->arena, SwitchArm, case_cnt);
                uint32_t idx = 0u;
                for (const ZeusSwitchCase *sc = st->switch_stmt.cases; sc != NULL; sc = sc->next) {
                    if (sc->is_default) { continue; }
                    uint64_t uv = (cond_ty == IR_I32) ? (uint64_t)(uint32_t)sc->value : (uint64_t)sc->value;
                    int64_t sv = (cond_ty == IR_I32) ? (int64_t)(int32_t)sc->value : sc->value;
                    arms[idx].uval = uv;
                    arms[idx].sval = sv;
                    arms[idx].bb = find_case_bb(b, sc->case_stmt);
                    idx++;
                }
                qsort(arms, case_cnt, sizeof(SwitchArm),
                      is_unsigned ? cmp_switch_arm_unsigned : cmp_switch_arm_signed);

                /* Deduplicate any cases that collapsed under 32-bit truncation */
                uint32_t uniq = 0u;
                for (uint32_t i = 0u; i < case_cnt; i++) {
                    if (uniq == 0u || arms[i].uval != arms[uniq - 1u].uval) {
                        arms[uniq++] = arms[i];
                    }
                }
                case_cnt = uniq;

                /* Partition sorted cases into dense jump-table clusters + sparse arms,
                 * then dispatch via balanced binary search across clusters! */
                SwitchCluster *clusters = ZEUS_ARENA_NEW_ARRAY(b->arena, SwitchCluster, case_cnt);
                uint32_t nclusters = 0u;
                for (uint32_t i = 0u; i < case_cnt; ) {
                    uint32_t best_j = i;
                    uint64_t lo_u = is_unsigned ? arms[i].uval : (uint64_t)arms[i].sval;
                    for (uint32_t j = i + 1u; j < case_cnt; j++) {
                        uint64_t hi_u = is_unsigned ? arms[j].uval : (uint64_t)arms[j].sval;
                        uint64_t span_m1 = hi_u - lo_u;
                        if (span_m1 >= 1024u) { break; }
                        uint32_t cnt = j - i + 1u;
                        uint64_t span = span_m1 + 1u;
                        /* Standard 50% density up to 512 entries; for large interpreter/parser
                         * switches (>=32 cases), allow >=20% density up to 1024 entries so
                         * multi-range opcode tables collapse into a single O(1) jump table! */
                        if ((cnt >= 5u && span <= 512u && (uint64_t)cnt * 2u >= span) ||
                            (cnt >= 32u && (uint64_t)cnt * 5u >= span)) {
                            best_j = j;
                        }
                    }
                    if (best_j > i) {
                        clusters[nclusters].lo = i;
                        clusters[nclusters].hi = best_j + 1u;
                        clusters[nclusters].is_jtable = true;
                        nclusters++;
                        i = best_j + 1u;
                    } else {
                        clusters[nclusters].lo = i;
                        clusters[nclusters].hi = i + 1u;
                        clusters[nclusters].is_jtable = false;
                        nclusters++;
                        i++;
                    }
                }
                emit_switch_clusters(b, cond_v, cond_ty, is_unsigned, arms, clusters,
                                     0u, nclusters, default_bb);
            } else {
                for (const ZeusSwitchCase *sc = st->switch_stmt.cases; sc != NULL; sc = sc->next) {
                    if (sc->is_default) { continue; }
                    uint32_t cbb = find_case_bb(b, sc->case_stmt);
                    uint32_t next_cmp_bb = ir_new_block(b->fn);
                    uint32_t cval = emit_const_i(b, cond_ty, (uint64_t)sc->value);
                    uint32_t eq = emit_icmp(b, IR_CMP_EQ, cond_v, cval);
                    (void)emit_inst(b, IR_BR, IR_VOID, eq, cbb, next_cmp_bb);
                    b->cur_bb = next_cmp_bb;
                }
                (void)emit_inst(b, IR_JMP, IR_VOID, default_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);
            }

            if (b->loop_depth >= ZEUS_ARRAY_LEN(b->loop_stack)) {
                zeus_diag_emit(b->diags, ZEUS_DIAG_ERROR, st->loc,
                              "maximum loop/switch nesting depth exceeded");
                b->had_error = true;
                break;
            }
            uint32_t prev_cont = b->loop_depth > 0u
                                     ? b->loop_stack[b->loop_depth - 1u].continue_bb
                                     : ZEUS_IR_NONE;
            b->loop_stack[b->loop_depth].break_bb = exit_bb;
            b->loop_stack[b->loop_depth].continue_bb = prev_cont;
            b->loop_depth++;

            uint32_t dead_bb = ir_new_block(b->fn);
            b->cur_bb = dead_bb;
            (void)emit_inst(b, IR_JMP, IR_VOID, exit_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);
            lower_stmt(b, st->switch_stmt.body);
            if (!ir_block_terminated(b->fn, b->cur_bb)) {
                (void)emit_inst(b, IR_JMP, IR_VOID, exit_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);
            }

            b->loop_depth--;
            b->cur_bb = exit_bb;
            break;
        }

        case STMT_IF: {
            uint32_t merge_bb = ir_new_block(b->fn);
            const ZeusStmt *cur_if = st;
            for (;;) {
                uint32_t then_bb = ir_new_block(b->fn);
                const ZeusStmt *els = cur_if->if_stmt.else_stmt;
                uint32_t else_bb = els != NULL ? ir_new_block(b->fn) : merge_bb;

                uint32_t cv = lower_expr(b, cur_if->if_stmt.cond);
                uint32_t cc = emit_bool_cond_typed(b, cv, cur_if->if_stmt.cond->type);
                (void)emit_br_hinted(b, cc, then_bb, else_bb, expr_branch_hint(cur_if->if_stmt.cond));

                b->cur_bb = then_bb;
                lower_stmt(b, cur_if->if_stmt.then_stmt);
                if (!ir_block_terminated(b->fn, b->cur_bb)) {
                    (void)emit_inst(b, IR_JMP, IR_VOID, merge_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);
                }

                if (els == NULL) {
                    break;
                }
                b->cur_bb = else_bb;
                if (els->kind == STMT_IF && els->next == NULL) {
                    cur_if = els;
                    continue;
                }
                lower_stmt(b, els);
                if (!ir_block_terminated(b->fn, b->cur_bb)) {
                    (void)emit_inst(b, IR_JMP, IR_VOID, merge_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);
                }
                break;
            }
            b->cur_bb = merge_bb;
            break;
        }

        case STMT_WHILE: {
            uint32_t cond_bb = ir_new_block(b->fn);
            uint32_t body_bb = ir_new_block(b->fn);
            uint32_t exit_bb = ir_new_block(b->fn);

            (void)emit_inst(b, IR_JMP, IR_VOID, cond_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);

            b->cur_bb = cond_bb;
            uint32_t cv = lower_expr(b, st->loop.cond);
            uint32_t cc = emit_bool_cond_typed(b, cv, st->loop.cond->type);
            (void)emit_br_hinted(b, cc, body_bb, exit_bb, expr_branch_hint(st->loop.cond));

            if (b->loop_depth >= ZEUS_ARRAY_LEN(b->loop_stack)) {
                zeus_diag_emit(b->diags, ZEUS_DIAG_ERROR, st->loc,
                              "maximum loop/switch nesting depth exceeded");
                b->had_error = true;
                break;
            }
            b->loop_stack[b->loop_depth].break_bb = exit_bb;
            b->loop_stack[b->loop_depth].continue_bb = cond_bb;
            b->loop_depth++;

            b->cur_bb = body_bb;
            lower_stmt(b, st->loop.body);
            if (!ir_block_terminated(b->fn, b->cur_bb)) {
                (void)emit_inst(b, IR_JMP, IR_VOID, cond_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);
            }

            b->loop_depth--;
            b->cur_bb = exit_bb;
            break;
        }

        case STMT_DO_WHILE: {
            uint32_t body_bb = ir_new_block(b->fn);
            uint32_t cond_bb = ir_new_block(b->fn);
            uint32_t exit_bb = ir_new_block(b->fn);

            (void)emit_inst(b, IR_JMP, IR_VOID, body_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);

            if (b->loop_depth >= ZEUS_ARRAY_LEN(b->loop_stack)) {
                zeus_diag_emit(b->diags, ZEUS_DIAG_ERROR, st->loc,
                              "maximum loop/switch nesting depth exceeded");
                b->had_error = true;
                break;
            }
            b->loop_stack[b->loop_depth].break_bb = exit_bb;
            b->loop_stack[b->loop_depth].continue_bb = cond_bb;
            b->loop_depth++;

            b->cur_bb = body_bb;
            lower_stmt(b, st->loop.body);
            if (!ir_block_terminated(b->fn, b->cur_bb)) {
                (void)emit_inst(b, IR_JMP, IR_VOID, cond_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);
            }
            b->loop_depth--;

            b->cur_bb = cond_bb;
            uint32_t cv = lower_expr(b, st->loop.cond);
            uint32_t cc = emit_bool_cond_typed(b, cv, st->loop.cond->type);
            (void)emit_br_hinted(b, cc, body_bb, exit_bb, expr_branch_hint(st->loop.cond));

            b->cur_bb = exit_bb;
            break;
        }

        case STMT_FOR: {
            for (const ZeusStmt *init = st->for_stmt.init; init != NULL; init = init->next) {
                lower_stmt(b, init);
            }
            uint32_t cond_bb = ir_new_block(b->fn);
            uint32_t body_bb = ir_new_block(b->fn);
            uint32_t post_bb = ir_new_block(b->fn);
            uint32_t exit_bb = ir_new_block(b->fn);

            (void)emit_inst(b, IR_JMP, IR_VOID, cond_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);

            b->cur_bb = cond_bb;
            if (st->for_stmt.cond != NULL) {
                uint32_t cv = lower_expr(b, st->for_stmt.cond);
                uint32_t cc = emit_bool_cond_typed(b, cv, st->for_stmt.cond->type);
                (void)emit_br_hinted(b, cc, body_bb, exit_bb, expr_branch_hint(st->for_stmt.cond));
            } else {
                (void)emit_inst(b, IR_JMP, IR_VOID, body_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);
            }

            if (b->loop_depth >= ZEUS_ARRAY_LEN(b->loop_stack)) {
                zeus_diag_emit(b->diags, ZEUS_DIAG_ERROR, st->loc,
                              "maximum loop/switch nesting depth exceeded");
                b->had_error = true;
                break;
            }
            b->loop_stack[b->loop_depth].break_bb = exit_bb;
            b->loop_stack[b->loop_depth].continue_bb = post_bb;
            b->loop_depth++;

            b->cur_bb = body_bb;
            lower_stmt(b, st->for_stmt.body);
            if (!ir_block_terminated(b->fn, b->cur_bb)) {
                (void)emit_inst(b, IR_JMP, IR_VOID, post_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);
            }
            b->loop_depth--;

            b->cur_bb = post_bb;
            if (st->for_stmt.post != NULL) {
                (void)lower_expr(b, st->for_stmt.post);
            }
            (void)emit_inst(b, IR_JMP, IR_VOID, cond_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);

            b->cur_bb = exit_bb;
            break;
        }

        case STMT_LABEL:
        case STMT_CASE:
        case STMT_DEFAULT:
            ZEUS_UNREACHABLE();
    }
}

static void resolve_global_type_size_align(const ZeusType *t, uint64_t *out_size,
                                           uint32_t *out_align) {
    if (t == NULL) {
        *out_size = 0u;
        *out_align = 1u;
        return;
    }
    if (t->kind == TY_ARRAY && t->base != NULL) {
        uint64_t esz = 0u;
        uint32_t eal = 1u;
        resolve_global_type_size_align(t->base, &esz, &eal);
        uint64_t sz = t->size;
        if (!t->is_incomplete && esz > 0u) {
            uint64_t prod = 0u;
            if (zeus_mul_u64(esz, t->array_len, &prod) && prod > sz) {
                sz = prod;
            }
        }
        uint32_t al = t->align > eal ? t->align : eal;
        *out_size = sz;
        *out_align = al > 0u ? al : 1u;
        return;
    }
    const ZeusType *eff = (t->is_incomplete && t->canon != NULL && t->canon->is_complete)
                              ? t->canon
                              : t;
    uint64_t sz = eff->size;
    uint32_t al = eff->align;
    if (t->align > al) { al = t->align; }
    *out_size = sz;
    *out_align = al > 0u ? al : 1u;
}

static void lower_global_list(IrBuilder *b, const ZeusGlobal *globals) {
    ZeusArena *arena = b->arena;
    ZeusIrModule *out_mod = b->mod;
    for (const ZeusGlobal *g = globals; g != NULL; g = g->next) {
        if (g->is_emitted) { continue; }
        ZeusIrData *gd = ZEUS_ARENA_NEW(arena, ZeusIrData);
        gd->name = g->name;
        gd->c_type = g->type;
        uint64_t gsz = 0u;
        uint32_t gal = 1u;
        resolve_global_type_size_align(g->type, &gsz, &gal);
        if (g->is_defined && g->init != NULL) {
            uint64_t isz = calc_global_init_size(g->init);
            if (isz > gsz) { gsz = isz; }
        }
        gd->len = (uint32_t)(gsz > 0u ? gsz : 1u);
        gd->align = gal > 0u ? gal : 1u;
        gd->is_static = g->is_static;
        gd->is_defined = g->is_defined;
        gd->is_rodata = false;
        gd->is_weak = g->is_weak;
        gd->visibility = g->visibility;
        gd->is_tls = g->is_tls;

        if (g->is_defined && g->init != NULL) {
            uint8_t *buf = (uint8_t *)zeus_arena_alloc_zero_aligned(arena, gd->len, 8u);
            ZEUS_ASSERT(buf != NULL);
            serialize_global_init(b, buf, gd->len, 0u, g->init, &gd->relocs);
            gd->bytes = buf;
        }

        if (out_mod->globals_tail == NULL) {
            out_mod->globals = gd;
            out_mod->globals_tail = gd;
        } else {
            out_mod->globals_tail->next = gd;
            out_mod->globals_tail = gd;
        }
        out_mod->global_count++;
    }
}

typedef struct IrDbgTypeCloneMap {
    const ZeusType *ht_src[512];
    ZeusType *ht_dst[512];
    uint32_t ht_count;
    const ZeusType *anc_src[33];
    ZeusType *anc_dst[33];
    uint32_t budget;
} IrDbgTypeCloneMap;

static ZeusType *ir_clone_dbg_type_rec(ZeusArena *arena, const ZeusType *src,
                                      IrDbgTypeCloneMap *map, uint32_t depth) {
    if (src == NULL || depth > 32u) {
        return NULL;
    }
    const ZeusType *key = ((src->kind == TY_STRUCT || src->kind == TY_UNION) &&
                          src->canon != NULL)
                             ? src->canon
                             : src;
    for (uint32_t d = 0u; d < depth; d++) {
        if (map->anc_src[d] == key) {
            return map->anc_dst[d];
        }
    }
    uint32_t h = (uint32_t)(((uintptr_t)key >> 4) * UINT32_C(2654435761)) & 511u;
    for (uint32_t probe = 0u; probe < 512u; probe++) {
        uint32_t slot = (h + probe) & 511u;
        if (map->ht_src[slot] == NULL) {
            break;
        }
        if (map->ht_src[slot] == key) {
            return map->ht_dst[slot];
        }
    }
    if (map->budget == 0u) {
        return NULL;
    }
    map->budget--;

    ZeusType *t = ZEUS_ARENA_NEW(arena, ZeusType);
    ZEUS_ASSERT(t != NULL);
    *t = *key;
    t->ptr_cache = NULL;
    t->canon = NULL;
    t->safec = NULL;
    if (key->kind == TY_STRUCT || key->kind == TY_UNION || key->kind == TY_ENUM) {
        t->fields = NULL;
        t->enum_consts = NULL;
        t->field_hash = NULL;
        t->field_hash_mask = 0u;
        t->enum_const_count = 0u;
    } else if (key->kind == TY_FUNC) {
        t->ret = NULL;
        t->param_types = NULL;
        t->param_count = 0u;
    }

    map->anc_src[depth] = key;
    map->anc_dst[depth] = t;
    if (map->ht_count < 384u) {
        for (uint32_t probe = 0u; probe < 512u; probe++) {
            uint32_t slot = (h + probe) & 511u;
            if (map->ht_src[slot] == NULL) {
                map->ht_src[slot] = key;
                map->ht_dst[slot] = t;
                map->ht_count++;
                break;
            }
        }
    }
    if (key->kind == TY_PTR || key->kind == TY_ARRAY || key->kind == TY_VECTOR) {
        t->base = ir_clone_dbg_type_rec(arena, key->base, map, depth + 1u);
    } else if (key->kind == TY_STRUCT || key->kind == TY_UNION) {
        t->canon = t;
        ZeusField *fh = NULL;
        ZeusField *ft = NULL;
        for (const ZeusField *f = key->fields; f != NULL; f = f->next) {
            if (f->name.ptr == NULL || f->name.len == 0u) {
                continue;
            }
            ZeusField *nf = ZEUS_ARENA_NEW(arena, ZeusField);
            ZEUS_ASSERT(nf != NULL);
            *nf = *f;
            nf->type = ir_clone_dbg_type_rec(arena, f->type, map, depth + 1u);
            nf->next = NULL;
            if (fh == NULL) {
                fh = nf;
                ft = nf;
            } else {
                ft->next = nf;
                ft = nf;
            }
        }
        t->fields = fh;
    } else if (key->kind == TY_ENUM) {
        t->canon = t;
    }
    return t;
}

static void lower_func_def(IrBuilder *b, const ZeusFunc *ast_fn, ZeusIrFunc *ir_fn) {
    ZeusArena *arena = b->arena;
    const ZeusTarget *target = b->target;
    IrDbgTypeCloneMap dbg_tmap;
    if (b->record_lines) {
        memset(&dbg_tmap, 0, sizeof(dbg_tmap));
        dbg_tmap.budget = 2048u;
    }

    ir_fn->name = ast_fn->asm_name.ptr != NULL ? ast_fn->asm_name : ast_fn->name;
    ir_fn->ret_type = ast_type_to_ir(ast_fn->type->ret);
    ir_fn->ret_abi = zeus_classify_abi_type(ast_fn->type->ret, target);
    ir_fn->c_ret_type = b->record_lines
                            ? ir_clone_dbg_type_rec(arena, ast_fn->type->ret, &dbg_tmap, 0u)
                            : NULL;
    ir_fn->param_count = ast_fn->type->param_count;
    ir_fn->is_static = ast_fn->is_static;
    ir_fn->is_defined = ast_fn->is_defined;
    ir_fn->is_variadic = ast_fn->type->is_variadic;
    ir_fn->is_weak = ast_fn->is_weak;
    ir_fn->visibility = ast_fn->visibility;
    ir_fn->is_noinline = ast_fn->is_noinline;
    ir_fn->is_constructor = ast_fn->is_constructor;
    ir_fn->is_destructor = ast_fn->is_destructor;
    ir_fn->force_emit = ast_fn->force_emit;
    ir_fn->ctor_priority = ast_fn->ctor_priority;
    ir_fn->dtor_priority = ast_fn->dtor_priority;
    ir_fn->wasm_export_name = ast_fn->wasm_export_name;
    ir_fn->wasm_import_module = ast_fn->wasm_import_module;
    ir_fn->wasm_import_name = ast_fn->wasm_import_name;
    ir_fn->has_indirect_br = ast_fn->has_computed_goto;
    ir_fn->has_dyn_alloca = false;
    ir_fn->src_line = ast_fn->loc.line;
    ir_fn->param_types = NULL;
    ir_fn->param_abis = NULL;
    ir_fn->next = NULL;

    if (ir_fn->param_count > 0u) {
        ir_fn->param_types = ZEUS_ARENA_NEW_ARRAY(arena, ZeusIrType, ir_fn->param_count);
        ir_fn->param_abis = ZEUS_ARENA_NEW_ARRAY(arena, ZeusAbiType, ir_fn->param_count);
        for (uint32_t i = 0u; i < ir_fn->param_count; i++) {
            ir_fn->param_types[i] = ast_type_to_ir(ast_fn->type->param_types[i]);
            ir_fn->param_abis[i] = zeus_classify_abi_type(ast_fn->type->param_types[i], target);
        }
    }

    if (!ast_fn->is_defined) {
        return;
    }

    b->fn = ir_fn;
    b->cur_ast_fn_id = ast_fn->id;
    b->cur_ast_func = ast_fn;
    b->safec_no_bounds = b->safec_mode &&
                         (((ast_fn->origin_flags & (ZEUS_FILE_SYSTEM | ZEUS_FILE_LEGACY)) != 0u) ||
                          (ast_fn->safec != NULL && ast_fn->safec->no_bounds_checks));
    b->safec_in_unsafe_stmt = b->safec_mode && ast_fn->safec != NULL && ast_fn->safec->is_unsafe;
    b->safec_unsafe_region_id = (b->safec_in_unsafe_stmt && ast_fn->safec != NULL)
                                    ? ast_fn->safec->unsafe_region_id
                                    : UINT32_MAX;
    b->cur_bb = ir_new_block(ir_fn);
    b->cur_line = ast_fn->loc.line;
    if (ast_fn->loc.filename != NULL && ast_fn->loc.filename[0] != '\0') {
        b->cur_file = ast_fn->loc.filename;
    }
    b->labels = NULL;
    b->case_ht_keys = NULL;
    b->case_ht_vals = NULL;
    b->case_ht_cap = 0u;
    b->case_ht_cnt = 0u;
    b->loop_depth = 0u;
    b->local_count = ast_fn->local_count;
    b->local_allocas = b->local_count > 0u
                           ? ZEUS_ARENA_NEW_ARRAY(arena, uint32_t, b->local_count)
                           : NULL;
    b->local_lo_allocas = NULL;
    b->local_hi_allocas = NULL;
    b->local_needs_wide = NULL;
    if (b->safec_mode && !b->safec_no_bounds && b->local_count > 0u) {
        b->local_lo_allocas = ZEUS_ARENA_NEW_ARRAY(arena, uint32_t, b->local_count);
        b->local_hi_allocas = ZEUS_ARENA_NEW_ARRAY(arena, uint32_t, b->local_count);
        b->local_needs_wide = ZEUS_ARENA_NEW_ARRAY(arena, uint8_t, b->local_count);
        safec_scan_mutated_params(b, ast_fn);
    }
    for (uint32_t i = 0u; i < b->local_count; i++) {
        b->local_allocas[i] = ZEUS_IR_NONE;
        if (b->local_lo_allocas != NULL) {
            b->local_lo_allocas[i] = ZEUS_IR_NONE;
            b->local_hi_allocas[i] = ZEUS_IR_NONE;
        }
    }

    for (uint32_t i = 0u; i < ast_fn->param_count; i++) {
        ZeusVar *pvar = ast_fn->params[i];
        ZeusAbiType pabi = ir_fn->param_abis[i];
        uint32_t slot = emit_alloca_entry(b, pvar->type->size, pvar->type->align);
        if (pvar->type->is_volatile || pvar->type->is_atomic) { ir_fn->insts[slot].is_volatile = true; }
        b->local_allocas[pvar->id] = slot;

        ZeusIrInst *arg_ins = ir_alloc_inst(ir_fn, IR_ARG,
                                           pabi.kind == ABI_SCALAR ? ast_type_to_ir(pvar->type) : IR_PTR);
        arg_ins->imm_u64 = i;
        arg_ins->a = (pabi.kind == ABI_SCALAR) ? ZEUS_IR_NONE : slot; /* Target slot for aggregate params */
        uint32_t arg_id = arg_ins->id;
        zeus_ir_append_inst(ir_fn, b->cur_bb, arg_id);

        if (pabi.kind == ABI_SCALAR) {
            (void)emit_inst(b, IR_STORE, IR_VOID, slot, arg_id, ZEUS_IR_NONE);
        }
    }

    /* Flat O(locals) preallocation using intrusive local list collected during parsing */
    for (const ZeusVar *var = ast_fn->locals_head; var != NULL; var = var->next_local) {
        if (var->static_global == NULL && b->local_allocas[var->id] == ZEUS_IR_NONE) {
            uint32_t slot = emit_alloca_entry(b, var->type->size, var->type->align);
            if (var->type->is_volatile || var->type->is_atomic) { ir_fn->insts[slot].is_volatile = true; }
            b->local_allocas[var->id] = slot;
            if (b->local_lo_allocas != NULL && safec_var_is_wide(b, var)) {
                b->local_lo_allocas[var->id] = emit_alloca_entry(b, target->ptr_size, target->ptr_size);
                b->local_hi_allocas[var->id] = emit_alloca_entry(b, target->ptr_size, target->ptr_size);
            }
        }
    }

    /* Safe C: allocate & initialize wide {lo, hi} slots for pointer parameters */
    if (b->local_lo_allocas != NULL) {
        for (uint32_t i = 0u; i < ast_fn->param_count; i++) {
            const ZeusVar *pvar = ast_fn->params[i];
            if (!safec_var_is_wide(b, pvar)) { continue; }
            /* Skip main(int argc, char **argv) */
            if (ast_fn->name.ptr != NULL && strcmp(ast_fn->name.ptr, "main") == 0) { continue; }
            const ZeusSafeCTypeMeta *pm = pvar->type->safec;
            if (pm == NULL && ast_fn->type != NULL && i < ast_fn->type->param_count &&
                ast_fn->type->param_types[i] != NULL) {
                pm = ast_fn->type->param_types[i]->safec;
            }
            if (safec_type_is_nt_ptr(pvar->type)) { continue; }
            uint32_t lo_s = emit_alloca_entry(b, target->ptr_size, target->ptr_size);
            uint32_t hi_s = emit_alloca_entry(b, target->ptr_size, target->ptr_size);
            b->local_lo_allocas[pvar->id] = lo_s;
            b->local_hi_allocas[pvar->id] = hi_s;
            uint32_t pv = emit_inst(b, IR_LOAD, IR_PTR, b->local_allocas[pvar->id], ZEUS_IR_NONE, ZEUS_IR_NONE);
            uint32_t hi_v = ZEUS_IR_NONE;
            uint64_t const_cnt = 0u;
            const ZeusType *cnt_ty = NULL;
            if (pm != NULL && pm->bounds_kind == SC_BND_ENDED_BY &&
                pm->bounds_ref_param >= 0 && (uint32_t)pm->bounds_ref_param < ast_fn->param_count) {
                const ZeusVar *evar = ast_fn->params[(uint32_t)pm->bounds_ref_param];
                hi_v = emit_inst(b, IR_LOAD, IR_PTR, b->local_allocas[evar->id], ZEUS_IR_NONE, ZEUS_IR_NONE);
            } else if (pm != NULL && pm->bounds_ref_param >= 0 &&
                       (uint32_t)pm->bounds_ref_param < ast_fn->param_count &&
                       safec_is_counted_or_sized(pm->bounds_kind)) {
                const ZeusVar *cvar = ast_fn->params[(uint32_t)pm->bounds_ref_param];
                uint32_t cv = emit_inst(b, IR_LOAD, ast_type_to_ir(cvar->type),
                                        b->local_allocas[cvar->id], ZEUS_IR_NONE, ZEUS_IR_NONE);
                uint64_t esz = (pm->bounds_kind == SC_BND_SIZED_BY ||
                                pm->bounds_kind == SC_BND_SIZED_BY_OR_NULL)
                                   ? 1u
                                   : (pvar->type->base != NULL && pvar->type->base->size > 0u
                                          ? pvar->type->base->size : 1u);
                bool or_null = (pm->bounds_kind == SC_BND_COUNTED_BY_OR_NULL ||
                                pm->bounds_kind == SC_BND_SIZED_BY_OR_NULL ||
                                pm->nullability == SC_NULL_NULLABLE);
                hi_v = emit_safec_hi_from_count(b, pv, cv, cvar->type, esz, or_null, pvar->loc);
            } else if (pm != NULL && pm->bounds_ref_param < 0 &&
                       safec_meta_eval_const_count(pm, &const_cnt, &cnt_ty)) {
                hi_v = emit_safec_hi_from_const_meta(b, pv, pvar->type, pm, const_cnt, cnt_ty,
                                                     pvar->loc);
            } else {
                /* Default parameter pointer is __single (1 element) */
                uint64_t esz = (pvar->type->base != NULL && pvar->type->base->size > 0u)
                                   ? pvar->type->base->size : 1u;
                hi_v = emit_safec_single_hi(b, pv, esz);
            }
            (void)emit_inst(b, IR_STORE, IR_VOID, lo_s, pv, ZEUS_IR_NONE);
            (void)emit_inst(b, IR_STORE, IR_VOID, hi_s, hi_v, ZEUS_IR_NONE);
        }
    }

    if (b->record_lines) {
        uint32_t total_dv = ast_fn->param_count;
        for (const ZeusVar *var = ast_fn->locals_head; var != NULL; var = var->next_local) {
            if (var->static_global == NULL && var->name.ptr != NULL &&
                strncmp(var->name.ptr, "__", 2u) != 0) {
                total_dv++;
            }
        }
        if (total_dv > 0u) {
            ir_fn->dbg_vars = ZEUS_ARENA_NEW_ARRAY(arena, ZeusIrDbgVar, total_dv);
            uint32_t dvi = 0u;
            for (uint32_t i = 0u; i < ast_fn->param_count; i++) {
                const ZeusVar *pvar = ast_fn->params[i];
                if (pvar == NULL || pvar->name.ptr == NULL) { continue; }
                ZeusIrDbgVar *dv = &ir_fn->dbg_vars[dvi++];
                dv->name = pvar->name;
                dv->c_type = ir_clone_dbg_type_rec(arena, pvar->type, &dbg_tmap, 0u);
                dv->decl_line = pvar->loc.line > 0u ? pvar->loc.line : ast_fn->loc.line;
                dv->alloca_id = (pvar->id < b->local_count) ? b->local_allocas[pvar->id] : ZEUS_IR_NONE;
                dv->ssa_val = ZEUS_IR_NONE;
                dv->param_idx = i;
                dv->is_param = true;
            }
            for (const ZeusVar *var = ast_fn->locals_head; var != NULL; var = var->next_local) {
                if (var->static_global != NULL || var->name.ptr == NULL ||
                    strncmp(var->name.ptr, "__", 2u) == 0) {
                    continue;
                }
                ZeusIrDbgVar *dv = &ir_fn->dbg_vars[dvi++];
                dv->name = var->name;
                dv->c_type = ir_clone_dbg_type_rec(arena, var->type, &dbg_tmap, 0u);
                dv->decl_line = var->loc.line > 0u ? var->loc.line : ast_fn->loc.line;
                dv->alloca_id = (var->id < b->local_count) ? b->local_allocas[var->id] : ZEUS_IR_NONE;
                dv->ssa_val = ZEUS_IR_NONE;
                dv->param_idx = 0u;
                dv->is_param = false;
            }
            ir_fn->dbg_var_count = dvi;
        }
    }

    emit_cyg_profile_call(b, "__cyg_profile_func_enter");

    lower_stmt(b, ast_fn->body);

    if (!ir_block_terminated(ir_fn, b->cur_bb)) {
        if (ir_fn->ret_type == IR_VOID) {
            emit_cyg_profile_call(b, "__cyg_profile_func_exit");
            (void)emit_inst(b, IR_RET, IR_VOID, ZEUS_IR_NONE, ZEUS_IR_NONE, ZEUS_IR_NONE);
        } else if ((b->ubsan_flags & ZEUS_UBSAN_RETURN) != 0u &&
                   (ast_fn->name.ptr == NULL || strcmp(ast_fn->name.ptr, "main") != 0)) {
            if ((b->ubsan_flags & ZEUS_UBSAN_TRAP_ONLY) == 0u) {
                emit_ubsan_call_only(b, ast_fn->loc,
                                     "execution reached the end of a value-returning function without returning a value");
            }
            (void)emit_inst(b, IR_TRAP, IR_VOID, ZEUS_IR_NONE, ZEUS_IR_NONE, ZEUS_IR_NONE);
        } else if (ir_fn->ret_abi.kind != ABI_SCALAR) {
            uint32_t dummy = emit_alloca_entry(b, ast_fn->type->ret->size, ast_fn->type->ret->align);
            emit_cyg_profile_call(b, "__cyg_profile_func_exit");
            (void)emit_inst(b, IR_RET, IR_VOID, dummy, ZEUS_IR_NONE, ZEUS_IR_NONE);
        } else if (zeus_ir_type_is_float(ir_fn->ret_type)) {
            uint32_t zero = emit_const_f(b, ir_fn->ret_type, 0.0);
            emit_cyg_profile_call(b, "__cyg_profile_func_exit");
            (void)emit_inst(b, IR_RET, IR_VOID, zero, ZEUS_IR_NONE, ZEUS_IR_NONE);
        } else {
            uint32_t zero = emit_const_i(b, ir_fn->ret_type, 0u);
            emit_cyg_profile_call(b, "__cyg_profile_func_exit");
            (void)emit_inst(b, IR_RET, IR_VOID, zero, ZEUS_IR_NONE, ZEUS_IR_NONE);
        }
    }

    for (uint32_t bb = 0u; bb < ir_fn->block_count; bb++) {
        if (!ir_block_terminated(ir_fn, bb)) {
            b->cur_bb = bb;
            (void)emit_inst(b, IR_UNREACHABLE, IR_VOID, ZEUS_IR_NONE, ZEUS_IR_NONE, ZEUS_IR_NONE);
        }
    }

    /* Populate CFG successor target lists on all IR_INDIRECT_BR terminators */
    if (ir_fn->has_indirect_br) {
        uint32_t n_targets = 0u;
        for (uint32_t bb = 0u; bb < ir_fn->block_count; bb++) {
            if (ir_fn->blocks[bb].addr_sym.ptr != NULL) {
                n_targets++;
            }
        }
        if (n_targets > 0u) {
            for (uint32_t i = 0u; i < ir_fn->inst_count; i++) {
                if (ir_fn->insts[i].op == IR_INDIRECT_BR) {
                    uint32_t start = zeus_ir_alloc_arg_pool(ir_fn, n_targets);
                    uint32_t k = 0u;
                    for (uint32_t bb = 0u; bb < ir_fn->block_count; bb++) {
                        if (ir_fn->blocks[bb].addr_sym.ptr != NULL) {
                            ir_fn->arg_pool[start + k++] = bb;
                        }
                    }
                    ir_fn->insts[i].arg_start = start;
                    ir_fn->insts[i].arg_count = n_targets;
                }
            }
        }
    }
}

bool zeus_ir_build_full(const ZeusProgram *prog, const ZeusTarget *target,
                       ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                       bool emit_debug_info, uint32_t safec_flags, uint32_t ubsan_flags,
                       ZeusIrModule *out_mod) {
    return zeus_ir_build_ext(prog, target, arena, interner, diags, emit_debug_info,
                             safec_flags, ubsan_flags, NULL, false, out_mod);
}

bool zeus_ir_build_ext(const ZeusProgram *prog, const ZeusTarget *target,
                      ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                      bool emit_debug_info, uint32_t safec_flags, uint32_t ubsan_flags,
                      const ZeusSafeCContractTable *user_contracts, bool instrument_functions,
                      ZeusIrModule *out_mod) {
    ZEUS_ASSERT(prog != NULL && target != NULL && arena != NULL && interner != NULL &&
               diags != NULL && out_mod != NULL);

    memset(out_mod, 0, sizeof(*out_mod));
    out_mod->target = target;
    out_mod->interner = interner;
    out_mod->emit_debug_info = emit_debug_info;
    out_mod->safec_enabled = (safec_flags & ZEUS_SAFEC_ENABLE) != 0u;

    if ((ubsan_flags & ZEUS_UBSAN_ENABLE) != 0u &&
        (ubsan_flags & (ZEUS_UBSAN_SIGNED_OVF | ZEUS_UBSAN_SHIFT | ZEUS_UBSAN_DIV_ZERO |
                        ZEUS_UBSAN_NULL_DEREF | ZEUS_UBSAN_ALIGN | ZEUS_UBSAN_UNREACHABLE)) == 0u) {
        ubsan_flags |= ZEUS_UBSAN_SIGNED_OVF | ZEUS_UBSAN_SHIFT | ZEUS_UBSAN_DIV_ZERO |
                       ZEUS_UBSAN_NULL_DEREF | ZEUS_UBSAN_ALIGN | ZEUS_UBSAN_UNREACHABLE;
    }

    IrBuilder b;
    memset(&b, 0, sizeof(b));
    b.target = target;
    b.arena = arena;
    b.interner = interner;
    b.diags = diags;
    b.mod = out_mod;
    b.record_lines = emit_debug_info;
    b.safec_mode = (safec_flags & ZEUS_SAFEC_ENABLE) != 0u;
    b.safec_flags = safec_flags;
    b.safec_panic_msg = (safec_flags & ZEUS_SAFEC_PANIC_MSG) != 0u;
    b.safec_prog_meta = prog->safec;
    b.safec_unsafe_region_id = UINT32_MAX;
    b.ubsan_flags = ubsan_flags;
    b.user_contracts = user_contracts;
    b.instrument_functions = instrument_functions;

    if (prog->func_count > 0u) {
        b.func_cap = prog->func_count;
        b.needed_funcs = (uint8_t *)zeus_arena_alloc_zero(arena, prog->func_count);
        b.func_queue = ZEUS_ARENA_NEW_ARRAY(arena, const ZeusFunc *, prog->func_count);
    }

    lower_global_list(&b, prog->globals);

    /* Enqueue externally visible definitions and keep non-builtin external decl stubs */
    for (const ZeusFunc *ast_fn = prog->funcs; ast_fn != NULL; ast_fn = ast_fn->next) {
        if (!ast_fn->is_defined) {
            if (strncmp(ast_fn->name.ptr, "__builtin_", 10u) == 0 ||
                strncmp(ast_fn->name.ptr, "__atomic_", 9u) == 0 ||
                strncmp(ast_fn->name.ptr, "__c11_atomic_", 13u) == 0 ||
                strncmp(ast_fn->name.ptr, "__sync_", 7u) == 0 ||
                strcmp(ast_fn->name.ptr, "__alloca") == 0) {
                continue;
            }
            ZeusIrFunc *ir_fn = ZEUS_ARENA_NEW(arena, ZeusIrFunc);
            lower_func_def(&b, ast_fn, ir_fn);
            if (out_mod->funcs_tail == NULL) {
                out_mod->funcs = ir_fn;
                out_mod->funcs_tail = ir_fn;
            } else {
                out_mod->funcs_tail->next = ir_fn;
                out_mod->funcs_tail = ir_fn;
            }
            out_mod->func_count++;
            continue;
        }
        if (!ast_fn->is_static || ast_fn->is_constructor || ast_fn->is_destructor ||
            ast_fn->force_emit || ast_fn->wasm_export_name.ptr != NULL) {
            mark_func_needed(&b, ast_fn);
        }
    }

    /* Demand-driven lowering: only emit static/inline functions reachable from live roots */
    while (b.func_q_head < b.func_q_tail) {
        const ZeusFunc *ast_fn = b.func_queue[b.func_q_head++];
        ZeusIrFunc *ir_fn = ZEUS_ARENA_NEW(arena, ZeusIrFunc);
        lower_func_def(&b, ast_fn, ir_fn);
        if (out_mod->funcs_tail == NULL) {
            out_mod->funcs = ir_fn;
            out_mod->funcs_tail = ir_fn;
        } else {
            out_mod->funcs_tail->next = ir_fn;
            out_mod->funcs_tail = ir_fn;
        }
        out_mod->func_count++;
    }

    /* On Mach-O and COFF/PE, register __attribute__((destructor)) functions via atexit()
     * from a synthesized constructor at the matching priority so LIFO teardown order
     * works identically across Apple ld64, LLVM lld-link, macho_link, and pe_link. */
    if (target->obj_format == ZEUS_OBJ_MACHO || target->obj_format == ZEUS_OBJ_COFF) {
        uint32_t dtor_idx = 0u;
        ZeusIrFunc *orig_tail = out_mod->funcs_tail;
        for (ZeusIrFunc *df = out_mod->funcs; df != NULL; df = df->next) {
            if (df->is_defined && df->is_destructor) {
                ZeusIrFunc *reg_fn = ZEUS_ARENA_NEW(arena, ZeusIrFunc);
                char rname[64];
                (void)snprintf(rname, sizeof(rname), "__zeus_dtor_reg_%u", dtor_idx++);
                reg_fn->name = zeus_intern(interner, rname);
                reg_fn->ret_type = IR_VOID;
                reg_fn->ret_abi.kind = ABI_SCALAR;
                reg_fn->ret_abi.scalar_ty = IR_VOID;
                reg_fn->is_static = true;
                reg_fn->is_defined = true;
                reg_fn->is_constructor = true;
                reg_fn->ctor_priority = df->dtor_priority;

                uint32_t bb = zeus_ir_new_block(reg_fn);
                ZeusIrInst *faddr = zeus_ir_alloc_inst(reg_fn, IR_SYM_ADDR, IR_PTR);
                faddr->sym = df->name;
                uint32_t faddr_id = faddr->id;
                zeus_ir_append_inst(reg_fn, bb, faddr_id);

                ZeusIrCallInfo *ci = ZEUS_ARENA_NEW(arena, ZeusIrCallInfo);
                ci->arg_abis = ZEUS_ARENA_NEW_ARRAY(arena, ZeusAbiType, 1u);
                ci->arg_abis[0].kind = ABI_SCALAR;
                ci->arg_abis[0].scalar_ty = IR_PTR;
                ci->arg_abis[0].size = target->ptr_size;
                ci->arg_abis[0].align = target->ptr_size;
                ci->ret_abi.kind = ABI_SCALAR;
                ci->ret_abi.scalar_ty = IR_I32;
                ci->ret_abi.is_signed = true;
                ci->ret_abi.size = 4u;
                ci->ret_abi.align = 4u;
                ci->fixed_arg_count = 1u;
                ci->is_variadic = false;

                uint32_t ap = zeus_ir_alloc_arg_pool(reg_fn, 1u);
                reg_fn->arg_pool[ap] = faddr_id;
                ZeusIrInst *call = zeus_ir_alloc_inst(reg_fn, IR_CALL, IR_I32);
                call->sym = zeus_intern(interner, "atexit");
                call->arg_start = ap;
                call->arg_count = 1u;
                call->call_ret_ptr = ZEUS_IR_NONE;
                call->call = ci;
                zeus_ir_append_inst(reg_fn, bb, call->id);

                ZeusIrInst *ret = zeus_ir_alloc_inst(reg_fn, IR_RET, IR_VOID);
                zeus_ir_append_inst(reg_fn, bb, ret->id);

                out_mod->funcs_tail->next = reg_fn;
                out_mod->funcs_tail = reg_fn;
                out_mod->func_count++;
            }
            if (df == orig_tail) { break; }
        }
    }

    if (b.needs_ubsan_rt) {
        emit_ubsan_runtime_helper(&b);
    }
    if (b.needs_safec_panic_rt) {
        emit_safec_panic_runtime_helper(&b);
    }

    return !b.had_error;
}

bool zeus_ir_build_safec(const ZeusProgram *prog, const ZeusTarget *target,
                        ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                        bool emit_debug_info, uint32_t safec_flags,
                        ZeusIrModule *out_mod) {
    return zeus_ir_build_full(prog, target, arena, interner, diags,
                             emit_debug_info, safec_flags, 0u, out_mod);
}

bool zeus_ir_build_ex(const ZeusProgram *prog, const ZeusTarget *target,
                     ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                     bool emit_debug_info, ZeusIrModule *out_mod) {
    return zeus_ir_build_safec(prog, target, arena, interner, diags, emit_debug_info, 0u, out_mod);
}

bool zeus_ir_build(const ZeusProgram *prog, const ZeusTarget *target,
                  ZeusArena *arena, ZeusInterner *interner, ZeusDiagList *diags,
                  ZeusIrModule *out_mod) {
    return zeus_ir_build_ex(prog, target, arena, interner, diags, false, out_mod);
}

void zeus_ir_stream_init(ZeusIrStream *st, const ZeusTarget *target,
                        ZeusInterner *interner, ZeusDiagList *diags) {
    ZEUS_ASSERT(st != NULL && target != NULL && interner != NULL && diags != NULL);
    memset(st, 0, sizeof(*st));
    st->target = target;
    st->interner = interner;
    st->diags = diags;
    st->mod.target = target;
    zeus_arena_init(&st->scratch, 128u * 1024u);
}

void zeus_ir_stream_free(ZeusIrStream *st) {
    if (st == NULL) { return; }
    free(st->func.blocks);
    free(st->func.insts);
    free(st->func.arg_pool);
    st->func.blocks = NULL;
    st->func.insts = NULL;
    st->func.arg_pool = NULL;
    zeus_arena_free(&st->scratch);
}

bool zeus_ir_stream_lower_func(ZeusIrStream *st, const ZeusFunc *ast_fn,
                              const ZeusGlobal *local_globals,
                              const ZeusIrFunc **out_fn,
                              const ZeusIrData **out_globals,
                              const ZeusIrData **out_rodata) {
    ZEUS_ASSERT(st != NULL && ast_fn != NULL);
    zeus_arena_reset(&st->scratch);
    st->mod.rodata = NULL;
    st->mod.rodata_tail = NULL;
    st->mod.globals = NULL;
    st->mod.globals_tail = NULL;

    /* Reset counts only — retain allocated blocks/insts/arg_pool heap buffers! */
    st->func.block_count = 0u;
    st->func.inst_count = 0u;
    st->func.arg_pool_count = 0u;

    IrBuilder b;
    memset(&b, 0, sizeof(b));
    b.target = st->target;
    b.arena = &st->scratch;
    b.interner = st->interner;
    b.diags = st->diags;
    b.mod = &st->mod;
    b.clit_counter = st->clit_counter;
    b.emitted_atomic_locks = st->emitted_atomic_locks;

    if (local_globals != NULL) {
        lower_global_list(&b, local_globals);
    }
    lower_func_def(&b, ast_fn, &st->func);
    st->clit_counter = b.clit_counter;
    st->emitted_atomic_locks = b.emitted_atomic_locks;

    if (out_fn != NULL) { *out_fn = &st->func; }
    if (out_globals != NULL) { *out_globals = st->mod.globals; }
    if (out_rodata != NULL) { *out_rodata = st->mod.rodata; }
    return !b.had_error;
}

bool zeus_ir_stream_lower_globals(ZeusIrStream *st, const ZeusGlobal *globals,
                                 const ZeusIrData **out_globals,
                                 const ZeusIrData **out_rodata) {
    ZEUS_ASSERT(st != NULL);
    zeus_arena_reset(&st->scratch);
    st->mod.rodata = NULL;
    st->mod.rodata_tail = NULL;
    st->mod.globals = NULL;
    st->mod.globals_tail = NULL;

    IrBuilder b;
    memset(&b, 0, sizeof(b));
    b.target = st->target;
    b.arena = &st->scratch;
    b.interner = st->interner;
    b.diags = st->diags;
    b.mod = &st->mod;
    b.clit_counter = st->clit_counter;

    lower_global_list(&b, globals);
    st->clit_counter = b.clit_counter;

    if (out_globals != NULL) { *out_globals = st->mod.globals; }
    if (out_rodata != NULL) { *out_rodata = st->mod.rodata; }
    return !b.had_error;
}

void zeus_ir_mod_stream_init(ZeusIrModStream *st, const ZeusTarget *target, ZeusArena *arena,
                            ZeusInterner *interner, ZeusDiagList *diags,
                            bool emit_debug_info, ZeusIrModule *out_mod) {
    ZEUS_ASSERT(st != NULL && target != NULL && arena != NULL && interner != NULL &&
               diags != NULL && out_mod != NULL);
    memset(st, 0, sizeof(*st));
    memset(out_mod, 0, sizeof(*out_mod));
    out_mod->target = target;
    out_mod->interner = interner;
    out_mod->emit_debug_info = emit_debug_info;
    st->target = target;
    st->arena = arena;
    st->interner = interner;
    st->diags = diags;
    st->mod = out_mod;
    st->emit_debug_info = emit_debug_info;
}

bool zeus_ir_mod_stream_lower_func(ZeusIrModStream *st, const ZeusFunc *ast_fn,
                                  const ZeusGlobal *local_globals) {
    ZEUS_ASSERT(st != NULL && ast_fn != NULL);
    IrBuilder b;
    memset(&b, 0, sizeof(b));
    b.target = st->target;
    b.arena = st->arena;
    b.interner = st->interner;
    b.diags = st->diags;
    b.mod = st->mod;
    b.record_lines = st->emit_debug_info;
    b.clit_counter = st->clit_counter;
    b.emitted_atomic_locks = st->emitted_atomic_locks;

    if (local_globals != NULL) {
        lower_global_list(&b, local_globals);
    }
    ZeusIrFunc *ir_fn = ZEUS_ARENA_NEW(st->arena, ZeusIrFunc);
    lower_func_def(&b, ast_fn, ir_fn);
    if (st->mod->funcs_tail == NULL) {
        st->mod->funcs = ir_fn;
        st->mod->funcs_tail = ir_fn;
    } else {
        st->mod->funcs_tail->next = ir_fn;
        st->mod->funcs_tail = ir_fn;
    }
    st->mod->func_count++;
    st->clit_counter = b.clit_counter;
    st->emitted_atomic_locks = b.emitted_atomic_locks;
    if (b.had_error) { st->had_error = true; }
    return !b.had_error;
}

bool zeus_ir_mod_stream_lower_globals(ZeusIrModStream *st, const ZeusGlobal *globals) {
    ZEUS_ASSERT(st != NULL);
    if (globals == NULL) { return true; }
    IrBuilder b;
    memset(&b, 0, sizeof(b));
    b.target = st->target;
    b.arena = st->arena;
    b.interner = st->interner;
    b.diags = st->diags;
    b.mod = st->mod;
    b.record_lines = st->emit_debug_info;
    b.clit_counter = st->clit_counter;
    b.emitted_atomic_locks = st->emitted_atomic_locks;
    lower_global_list(&b, globals);
    st->clit_counter = b.clit_counter;
    st->emitted_atomic_locks = b.emitted_atomic_locks;
    if (b.had_error) { st->had_error = true; }
    return !b.had_error;
}

typedef struct IrSymSet {
    const char **keys;
    uint32_t cap;
    uint32_t count;
    bool oom;
} IrSymSet;

static bool ir_symset_init(IrSymSet *set, uint32_t initial_est) {
    uint64_t target = (uint64_t)initial_est * 2u;
    if (target < 1024u) { target = 1024u; }
    uint32_t cap = 1024u;
    while ((uint64_t)cap < target && cap < (UINT32_C(1) << 30)) {
        cap <<= 1;
    }
    size_t bytes = 0u;
    if (!zeus_mul_size((size_t)cap, sizeof(const char *), &bytes)) {
        set->keys = NULL;
        set->cap = 0u;
        set->count = 0u;
        set->oom = true;
        return false;
    }
    set->keys = (const char **)calloc((size_t)cap, sizeof(const char *));
    if (set->keys == NULL) {
        set->cap = 0u;
        set->count = 0u;
        set->oom = true;
        return false;
    }
    set->cap = cap;
    set->count = 0u;
    set->oom = false;
    return true;
}

static void ir_symset_free(IrSymSet *set) {
    free((void *)set->keys);
    set->keys = NULL;
    set->cap = 0u;
    set->count = 0u;
}

static bool ir_symset_grow(IrSymSet *set) {
    if (set->cap >= (UINT32_C(1) << 30)) {
        set->oom = true;
        return false;
    }
    uint32_t ncap = set->cap << 1;
    size_t bytes = 0u;
    if (!zeus_mul_size((size_t)ncap, sizeof(const char *), &bytes)) {
        set->oom = true;
        return false;
    }
    const char **nkeys = (const char **)calloc((size_t)ncap, sizeof(const char *));
    if (nkeys == NULL) {
        set->oom = true;
        return false;
    }
    uint32_t nmask = ncap - 1u;
    for (uint32_t i = 0u; i < set->cap; i++) {
        const char *k = set->keys[i];
        if (k == NULL) { continue; }
        uint32_t h = (uint32_t)(((uintptr_t)k >> 3) * UINT32_C(2654435761)) & nmask;
        for (uint32_t p = 0u; p < ncap; p++) {
            if (nkeys[h] == NULL) {
                nkeys[h] = k;
                break;
            }
            h = (h + 1u) & nmask;
        }
    }
    free((void *)set->keys);
    set->keys = nkeys;
    set->cap = ncap;
    return true;
}

static void ir_symset_add(IrSymSet *set, const char *ptr) {
    if (ptr == NULL || set->oom || set->keys == NULL || set->cap == 0u) { return; }
    if (set->count >= (set->cap >> 1)) {
        if (!ir_symset_grow(set)) { return; }
    }
    uint32_t mask = set->cap - 1u;
    uint32_t h = (uint32_t)(((uintptr_t)ptr >> 3) * UINT32_C(2654435761)) & mask;
    for (uint32_t p = 0u; p < set->cap; p++) {
        if (set->keys[h] == NULL) {
            set->keys[h] = ptr;
            set->count++;
            return;
        }
        if (set->keys[h] == ptr) { return; }
        h = (h + 1u) & mask;
    }
    set->oom = true;
}

static bool ir_symset_has(const IrSymSet *set, const char *ptr) {
    if (ptr == NULL || set->keys == NULL || set->cap == 0u) { return false; }
    uint32_t mask = set->cap - 1u;
    uint32_t h = (uint32_t)(((uintptr_t)ptr >> 3) * UINT32_C(2654435761)) & mask;
    for (uint32_t p = 0u; p < set->cap; p++) {
        if (set->keys[h] == NULL) { return false; }
        if (set->keys[h] == ptr) { return true; }
        h = (h + 1u) & mask;
    }
    return false;
}

static void ir_symset_scan_func(const ZeusIrFunc *f, IrSymSet *set) {
    if (f == NULL || !f->is_defined || set->oom) { return; }
    for (uint32_t i = 0u; i < f->inst_count && !set->oom; i++) {
        const ZeusIrInst *ins = &f->insts[i];
        if ((ins->op == IR_CALL || ins->op == IR_SYM_ADDR || ins->op == IR_GLOBAL_ADDR) &&
            ins->sym.ptr != NULL) {
            ir_symset_add(set, ins->sym.ptr);
        }
    }
}

bool zeus_ir_mod_stream_finish(ZeusIrModStream *st, const ZeusProgram *prog) {
    ZEUS_ASSERT(st != NULL && prog != NULL);
    ZeusIrModule *out_mod = st->mod;
    ZeusArena *arena = st->arena;
    const ZeusTarget *target = st->target;
    ZeusInterner *interner = st->interner;

    IrBuilder b;
    memset(&b, 0, sizeof(b));
    b.target = target;
    b.arena = arena;
    b.interner = interner;
    b.diags = st->diags;
    b.mod = out_mod;
    b.record_lines = st->emit_debug_info;
    b.clit_counter = st->clit_counter;
    b.emitted_atomic_locks = st->emitted_atomic_locks;

    lower_global_list(&b, prog->globals);

    /* Add external declaration stubs and count deferred defined bodies (static inline / sys headers) */
    uint32_t deferred_cnt = 0u;
    for (const ZeusFunc *ast_fn = prog->funcs; ast_fn != NULL; ast_fn = ast_fn->next) {
        if (!ast_fn->is_defined) {
            if (strncmp(ast_fn->name.ptr, "__builtin_", 10u) == 0 ||
                strncmp(ast_fn->name.ptr, "__atomic_", 9u) == 0 ||
                strncmp(ast_fn->name.ptr, "__c11_atomic_", 13u) == 0 ||
                strncmp(ast_fn->name.ptr, "__sync_", 7u) == 0 ||
                strcmp(ast_fn->name.ptr, "__alloca") == 0) {
                continue;
            }
            ZeusIrFunc *ir_fn = ZEUS_ARENA_NEW(arena, ZeusIrFunc);
            lower_func_def(&b, ast_fn, ir_fn);
            if (out_mod->funcs_tail == NULL) {
                out_mod->funcs = ir_fn;
                out_mod->funcs_tail = ir_fn;
            } else {
                out_mod->funcs_tail->next = ir_fn;
                out_mod->funcs_tail = ir_fn;
            }
            out_mod->func_count++;
        } else if (ast_fn->body != NULL) {
            deferred_cnt++;
        }
    }

    if (deferred_cnt > 0u) {
        const ZeusFunc **defs = ZEUS_ARENA_NEW_ARRAY(arena, const ZeusFunc *, deferred_cnt);
        uint8_t *done = (uint8_t *)zeus_arena_alloc_zero(arena, deferred_cnt);
        uint32_t di = 0u;
        for (const ZeusFunc *ast_fn = prog->funcs; ast_fn != NULL; ast_fn = ast_fn->next) {
            if (ast_fn->is_defined && ast_fn->body != NULL) {
                defs[di++] = ast_fn;
            }
        }
        /* Build O(N) resizable hash set of all symbols referenced by emitted funcs/globals/rodata */
        IrSymSet symset;
        uint64_t est64 = (uint64_t)out_mod->func_count + (uint64_t)out_mod->global_count +
                         (uint64_t)out_mod->rodata_count + (uint64_t)deferred_cnt + 256u;
        uint32_t est = (est64 > (UINT32_C(1) << 29)) ? (UINT32_C(1) << 29) : (uint32_t)est64;
        if (!ir_symset_init(&symset, est)) {
            ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
            if (b.diags != NULL) {
                zeus_diag_emit(b.diags, ZEUS_DIAG_ERROR, loc,
                              "out of memory building IR symbol set");
            }
            st->had_error = true;
            return false;
        }
        for (const ZeusIrFunc *f = out_mod->funcs; f != NULL && !symset.oom; f = f->next) {
            ir_symset_scan_func(f, &symset);
        }
        for (const ZeusIrData *d = out_mod->globals; d != NULL && !symset.oom; d = d->next) {
            for (const ZeusIrDataReloc *r = d->relocs; r != NULL && !symset.oom; r = r->next) {
                ir_symset_add(&symset, r->sym.ptr);
            }
        }
        for (const ZeusIrData *d = out_mod->rodata; d != NULL && !symset.oom; d = d->next) {
            for (const ZeusIrDataReloc *r = d->relocs; r != NULL && !symset.oom; r = r->next) {
                ir_symset_add(&symset, r->sym.ptr);
            }
        }
        bool progress = !symset.oom;
        while (progress) {
            progress = false;
            for (uint32_t i = 0u; i < deferred_cnt && !symset.oom; i++) {
                if (done[i]) { continue; }
                const ZeusFunc *af = defs[i];
                ZeusStr sym = af->asm_name.ptr != NULL ? af->asm_name : af->name;
                bool need_init = af->is_constructor || af->is_destructor || !af->is_static ||
                                 af->force_emit || af->wasm_export_name.ptr != NULL;
                if (need_init || ir_symset_has(&symset, sym.ptr)) {
                    done[i] = 1u;
                    ZeusIrFunc *ir_fn = ZEUS_ARENA_NEW(arena, ZeusIrFunc);
                    lower_func_def(&b, af, ir_fn);
                    if (out_mod->funcs_tail == NULL) {
                        out_mod->funcs = ir_fn;
                        out_mod->funcs_tail = ir_fn;
                    } else {
                        out_mod->funcs_tail->next = ir_fn;
                        out_mod->funcs_tail = ir_fn;
                    }
                    out_mod->func_count++;
                    ir_symset_scan_func(ir_fn, &symset);
                    progress = true;
                }
            }
            if (symset.oom) { break; }
        }
        bool symset_oom = symset.oom;
        ir_symset_free(&symset);
        if (symset_oom) {
            ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
            if (b.diags != NULL) {
                zeus_diag_emit(b.diags, ZEUS_DIAG_ERROR, loc,
                              "out of memory growing IR symbol set");
            }
            st->had_error = true;
            return false;
        }
    }

    /* Prune unreferenced static IR functions (matches demand-driven zeus_ir_build_safec) */
    uint32_t n_fns = out_mod->func_count;
    if (n_fns > 0u) {
        ZeusIrFunc **fn_arr = ZEUS_ARENA_NEW_ARRAY(arena, ZeusIrFunc *, n_fns);
        uint8_t *live = (uint8_t *)zeus_arena_alloc_zero(arena, n_fns);
        uint32_t *q = ZEUS_ARENA_NEW_ARRAY(arena, uint32_t, n_fns);
        uint32_t qh = 0u, qt = 0u;
        /* Hash map from sym ptr -> fn_arr index */
        uint32_t hcap = 16u;
        while (hcap < n_fns * 2u) { hcap <<= 1; }
        const char **hkeys = ZEUS_ARENA_NEW_ARRAY(arena, const char *, hcap);
        uint32_t *hvals = ZEUS_ARENA_NEW_ARRAY(arena, uint32_t, hcap);
        uint32_t hmask = hcap - 1u;
        uint32_t idx = 0u;
        for (ZeusIrFunc *f = out_mod->funcs; f != NULL; f = f->next, idx++) {
            fn_arr[idx] = f;
            if (!f->is_defined || !f->is_static || f->is_constructor || f->is_destructor ||
                f->force_emit || f->wasm_export_name.ptr != NULL) {
                live[idx] = 1u;
                q[qt++] = idx;
            }
            if (f->is_defined && f->is_static && f->name.ptr != NULL) {
                uint32_t h = (uint32_t)(((uintptr_t)f->name.ptr >> 3) * UINT32_C(2654435761)) & hmask;
                while (hkeys[h] != NULL && hkeys[h] != f->name.ptr) { h = (h + 1u) & hmask; }
                hkeys[h] = f->name.ptr;
                hvals[h] = idx;
            }
        }
        /* Mark static functions referenced by globals / rodata */
        for (const ZeusIrData *d = out_mod->globals; d != NULL; d = d->next) {
            for (const ZeusIrDataReloc *r = d->relocs; r != NULL; r = r->next) {
                if (r->sym.ptr == NULL) { continue; }
                uint32_t h = (uint32_t)(((uintptr_t)r->sym.ptr >> 3) * UINT32_C(2654435761)) & hmask;
                while (hkeys[h] != NULL) {
                    if (hkeys[h] == r->sym.ptr) {
                        uint32_t fi = hvals[h];
                        if (!live[fi]) { live[fi] = 1u; q[qt++] = fi; }
                        break;
                    }
                    h = (h + 1u) & hmask;
                }
            }
        }
        for (const ZeusIrData *d = out_mod->rodata; d != NULL; d = d->next) {
            for (const ZeusIrDataReloc *r = d->relocs; r != NULL; r = r->next) {
                if (r->sym.ptr == NULL) { continue; }
                uint32_t h = (uint32_t)(((uintptr_t)r->sym.ptr >> 3) * UINT32_C(2654435761)) & hmask;
                while (hkeys[h] != NULL) {
                    if (hkeys[h] == r->sym.ptr) {
                        uint32_t fi = hvals[h];
                        if (!live[fi]) { live[fi] = 1u; q[qt++] = fi; }
                        break;
                    }
                    h = (h + 1u) & hmask;
                }
            }
        }
        /* BFS through live functions */
        while (qh < qt) {
            const ZeusIrFunc *f = fn_arr[q[qh++]];
            if (!f->is_defined) { continue; }
            for (uint32_t i = 0u; i < f->inst_count; i++) {
                const ZeusIrInst *ins = &f->insts[i];
                if ((ins->op == IR_CALL || ins->op == IR_SYM_ADDR || ins->op == IR_GLOBAL_ADDR) &&
                    ins->sym.ptr != NULL) {
                    uint32_t h = (uint32_t)(((uintptr_t)ins->sym.ptr >> 3) * UINT32_C(2654435761)) & hmask;
                    while (hkeys[h] != NULL) {
                        if (hkeys[h] == ins->sym.ptr) {
                            uint32_t fi = hvals[h];
                            if (!live[fi]) { live[fi] = 1u; q[qt++] = fi; }
                            break;
                        }
                        h = (h + 1u) & hmask;
                    }
                }
            }
        }
        /* Rebuild funcs list dropping dead static functions */
        out_mod->funcs = NULL;
        out_mod->funcs_tail = NULL;
        out_mod->func_count = 0u;
        for (uint32_t i = 0u; i < n_fns; i++) {
            ZeusIrFunc *f = fn_arr[i];
            if (live[i]) {
                f->next = NULL;
                if (out_mod->funcs_tail == NULL) { out_mod->funcs = f; }
                else { out_mod->funcs_tail->next = f; }
                out_mod->funcs_tail = f;
                out_mod->func_count++;
            } else {
                free(f->blocks);
                free(f->insts);
                free(f->inst_lines);
                free(f->trap_infos);
                free(f->arg_pool);
                f->blocks = NULL;
                f->insts = NULL;
                f->inst_lines = NULL;
                f->trap_infos = NULL;
                f->arg_pool = NULL;
            }
        }
    }

    if (target->obj_format == ZEUS_OBJ_MACHO || target->obj_format == ZEUS_OBJ_COFF) {
        uint32_t dtor_idx = 0u;
        ZeusIrFunc *orig_tail = out_mod->funcs_tail;
        for (ZeusIrFunc *df = out_mod->funcs; df != NULL; df = df->next) {
            if (df->is_defined && df->is_destructor) {
                ZeusIrFunc *reg_fn = ZEUS_ARENA_NEW(arena, ZeusIrFunc);
                char rname[64];
                (void)snprintf(rname, sizeof(rname), "__zeus_dtor_reg_%u", dtor_idx++);
                reg_fn->name = zeus_intern(interner, rname);
                reg_fn->ret_type = IR_VOID;
                reg_fn->ret_abi.kind = ABI_SCALAR;
                reg_fn->ret_abi.scalar_ty = IR_VOID;
                reg_fn->is_static = true;
                reg_fn->is_defined = true;
                reg_fn->is_constructor = true;
                reg_fn->ctor_priority = df->dtor_priority;

                uint32_t bb = zeus_ir_new_block(reg_fn);
                ZeusIrInst *faddr = zeus_ir_alloc_inst(reg_fn, IR_SYM_ADDR, IR_PTR);
                faddr->sym = df->name;
                uint32_t faddr_id = faddr->id;
                zeus_ir_append_inst(reg_fn, bb, faddr_id);

                ZeusIrCallInfo *ci = ZEUS_ARENA_NEW(arena, ZeusIrCallInfo);
                ci->arg_abis = ZEUS_ARENA_NEW_ARRAY(arena, ZeusAbiType, 1u);
                ci->arg_abis[0].kind = ABI_SCALAR;
                ci->arg_abis[0].scalar_ty = IR_PTR;
                ci->arg_abis[0].size = target->ptr_size;
                ci->arg_abis[0].align = target->ptr_size;
                ci->ret_abi.kind = ABI_SCALAR;
                ci->ret_abi.scalar_ty = IR_I32;
                ci->ret_abi.is_signed = true;
                ci->ret_abi.size = 4u;
                ci->ret_abi.align = 4u;
                ci->fixed_arg_count = 1u;
                ci->is_variadic = false;

                uint32_t ap = zeus_ir_alloc_arg_pool(reg_fn, 1u);
                reg_fn->arg_pool[ap] = faddr_id;
                ZeusIrInst *call = zeus_ir_alloc_inst(reg_fn, IR_CALL, IR_I32);
                call->sym = zeus_intern(interner, "atexit");
                call->arg_start = ap;
                call->arg_count = 1u;
                call->call_ret_ptr = ZEUS_IR_NONE;
                call->call = ci;
                zeus_ir_append_inst(reg_fn, bb, call->id);

                ZeusIrInst *ret = zeus_ir_alloc_inst(reg_fn, IR_RET, IR_VOID);
                zeus_ir_append_inst(reg_fn, bb, ret->id);

                out_mod->funcs_tail->next = reg_fn;
                out_mod->funcs_tail = reg_fn;
                out_mod->func_count++;
            }
            if (df == orig_tail) { break; }
        }
    }

    st->clit_counter = b.clit_counter;
    st->emitted_atomic_locks = b.emitted_atomic_locks;
    if (b.had_error) { st->had_error = true; }
    return !st->had_error;
}

void zeus_ir_module_free(ZeusIrModule *mod) {
    if (mod == NULL) {
        return;
    }
    for (ZeusIrFunc *fn = mod->funcs; fn != NULL; fn = fn->next) {
        free(fn->blocks);
        free(fn->insts);
        free(fn->inst_lines);
        free(fn->trap_infos);
        free(fn->arg_pool);
        fn->blocks = NULL;
        fn->insts = NULL;
        fn->inst_lines = NULL;
        fn->inst_lines_cap = 0u;
        fn->trap_infos = NULL;
        fn->trap_info_count = 0u;
        fn->trap_info_cap = 0u;
        fn->arg_pool = NULL;
    }
    ZeusIrData *rd = mod->rodata;
    while (rd != NULL) {
        ZeusIrData *next_rd = rd->next;
        if (rd->heap_owned) {
            free(rd);
        }
        rd = next_rd;
    }
    mod->rodata = NULL;
    mod->rodata_tail = NULL;
    mod->rodata_count = 0u;
}
