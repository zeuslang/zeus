#include "ir/ir_build_internal.h"
#include "safec/sc_os_contracts_gen.h"

void safec_mark_ir_unsafe_used(IrBuilder *b) {
    if (b == NULL || b->safec_prog_meta == NULL) { return; }
    if (b->safec_unsafe_region_id < b->safec_prog_meta->unsafe_region_count) {
        b->safec_prog_meta->unsafe_regions[b->safec_unsafe_region_id].used = true;
    }
}

bool safec_os_param_accepts_null(const IrBuilder *b, const ZeusExpr *callee, uint32_t param_idx) {
    if (callee == NULL || param_idx >= 32u) { return false; }
    if (callee->kind != EXPR_FUNC_REF || callee->func_ref == NULL ||
        callee->func_ref->name.ptr == NULL) {
        return false;
    }
    const char *name = callee->func_ref->name.ptr;
    if (strncmp(name, "__isoc99_", 9u) == 0) { name += 9; }
    else if (strncmp(name, "__isoc23_", 9u) == 0) { name += 9; }
    else if (strncmp(name, "__mingw_", 8u) == 0) { name += 8; }
    if (b != NULL && b->user_contracts != NULL) {
        const ZeusSafeCUserContract *uc = zeus_safec_user_contract_find(b->user_contracts, name);
        if (uc != NULL && (uc->null_arg_mask & (1u << param_idx)) != 0u) {
            return true;
        }
    }
    const ZeusSafeCOsContract *c = zeus_safec_os_contract_find(name);
    return c != NULL && (c->null_arg_mask & (1u << param_idx)) != 0u;
}

static uint32_t ir_func_add_trap_info(ZeusIrFunc *fn, const char *reason, ZeusSourceLoc loc) {
    if (fn->trap_info_count >= fn->trap_info_cap) {
        uint32_t nc = fn->trap_info_cap != 0u ? fn->trap_info_cap * 2u : 16u;
        ZeusIrTrapInfo *nt = (ZeusIrTrapInfo *)realloc(
            fn->trap_infos, (size_t)nc * sizeof(ZeusIrTrapInfo));
        ZEUS_ASSERT(nt != NULL);
        fn->trap_infos = nt;
        fn->trap_info_cap = nc;
    }
    uint32_t idx = fn->trap_info_count++;
    fn->trap_infos[idx].reason = (reason != NULL) ? reason : "safety check failed";
    fn->trap_infos[idx].loc = loc;
    fn->trap_infos[idx].reported = false;
    return idx;
}

static ZeusStr intern_safec_panic_str(IrBuilder *b, const char *text) {
    ZeusStr s = zeus_intern(b->interner, text);
    for (uint32_t i = 0u; i < b->safec_str_cnt; i++) {
        if (b->safec_str_keys[i] == s.ptr) {
            return b->safec_str_syms[i];
        }
    }
    ZeusStr sym = intern_rodata_string_aligned(b, s, 1u);
    if (b->safec_str_cnt < 32u) {
        b->safec_str_keys[b->safec_str_cnt] = s.ptr;
        b->safec_str_syms[b->safec_str_cnt] = sym;
        b->safec_str_cnt++;
    }
    return sym;
}

void emit_safec_trap_if(IrBuilder *b, uint32_t cond_i32, const char *reason,
                               ZeusSourceLoc loc) {
    uint32_t trap_bb = ir_new_block(b->fn);
    uint32_t ok_bb = ir_new_block(b->fn);
    uint32_t br_id = emit_inst(b, IR_BR, IR_VOID, cond_i32, trap_bb, ok_bb);
    b->fn->insts[br_id].cmp = 2u; /* expect-false -> cold outline */
    b->cur_bb = trap_bb;
    if (b->safec_panic_msg && b->target->os != ZEUS_OS_WASI) {
        b->needs_safec_panic_rt = true;
        const char *fn_name = (b->cur_ast_func != NULL && b->cur_ast_func->name.ptr != NULL)
                                  ? b->cur_ast_func->name.ptr
                                  : "<fn>";
        const char *file_name = (loc.filename != NULL) ? loc.filename : "<file>";
        const char *rsn = (reason != NULL) ? reason : "safety check failed";
        ZeusStr fn_sym = intern_safec_panic_str(b, fn_name);
        ZeusStr rsn_sym = intern_safec_panic_str(b, rsn);
        ZeusStr fl_sym = intern_safec_panic_str(b, file_name);
        ZeusIrInst *i_fn = ir_alloc_inst(b->fn, IR_SYM_ADDR, IR_PTR);
        i_fn->sym = fn_sym;
        uint32_t a0 = i_fn->id;
        ir_append_inst_b(b, a0);
        ZeusIrInst *i_rsn = ir_alloc_inst(b->fn, IR_SYM_ADDR, IR_PTR);
        i_rsn->sym = rsn_sym;
        uint32_t a1 = i_rsn->id;
        ir_append_inst_b(b, a1);
        ZeusIrInst *i_fl = ir_alloc_inst(b->fn, IR_SYM_ADDR, IR_PTR);
        i_fl->sym = fl_sym;
        uint32_t a2 = i_fl->id;
        ir_append_inst_b(b, a2);
        uint32_t a3 = emit_const_i(b, IR_I32, (uint64_t)loc.line);

        uint32_t ap = zeus_ir_alloc_arg_pool(b->fn, 4u);
        b->fn->arg_pool[ap + 0u] = a0;
        b->fn->arg_pool[ap + 1u] = a1;
        b->fn->arg_pool[ap + 2u] = a2;
        b->fn->arg_pool[ap + 3u] = a3;

        if (b->safec_panic_ci == NULL) {
            ZeusIrCallInfo *ci = ZEUS_ARENA_NEW(b->arena, ZeusIrCallInfo);
            ci->arg_abis = ZEUS_ARENA_NEW_ARRAY(b->arena, ZeusAbiType, 4u);
            for (uint32_t k = 0u; k < 3u; k++) {
                ci->arg_abis[k].kind = ABI_SCALAR;
                ci->arg_abis[k].scalar_ty = IR_PTR;
                ci->arg_abis[k].size = b->target->ptr_size;
                ci->arg_abis[k].align = b->target->ptr_size;
            }
            ci->arg_abis[3].kind = ABI_SCALAR;
            ci->arg_abis[3].scalar_ty = IR_I32;
            ci->arg_abis[3].is_signed = true;
            ci->arg_abis[3].size = 4u;
            ci->arg_abis[3].align = 4u;
            ci->ret_abi.kind = ABI_SCALAR;
            ci->ret_abi.scalar_ty = IR_VOID;
            ci->fixed_arg_count = 4u;
            b->safec_panic_ci = ci;
        }

        ZeusIrInst *call = ir_alloc_inst(b->fn, IR_CALL, IR_VOID);
        call->sym = zeus_intern(b->interner, "__safec_panic_at");
        call->arg_start = ap;
        call->arg_count = 4u;
        call->call_ret_ptr = ZEUS_IR_NONE;
        call->call = b->safec_panic_ci;
        ir_append_inst_b(b, call->id);
    }
    uint32_t trap_id = emit_inst(b, IR_TRAP, IR_VOID, ZEUS_IR_NONE, ZEUS_IR_NONE, ZEUS_IR_NONE);
    ZeusSourceLoc tloc = loc;
    if (tloc.filename == NULL || tloc.filename[0] == '\0') {
        tloc.filename = (b->cur_file != NULL && b->cur_file[0] != '\0')
                            ? b->cur_file
                            : b->mod->src_filename;
    }
    if (tloc.line == 0u) { tloc.line = b->cur_line; }
    uint32_t ti = ir_func_add_trap_info(b->fn, reason, tloc);
    b->fn->insts[trap_id].cmp = 1u; /* tagged Safe C runtime trap */
    b->fn->insts[trap_id].arg_start = ti;
    b->cur_bb = ok_bb;
}

void emit_ubsan_call_only(IrBuilder *b, ZeusSourceLoc loc, const char *kind) {
    b->needs_ubsan_rt = true;
    const char *file_name = (loc.filename != NULL && loc.filename[0] != '\0')
                                ? loc.filename
                                : (b->cur_file != NULL && b->cur_file[0] != '\0')
                                      ? b->cur_file
                                      : (b->mod->src_filename != NULL ? b->mod->src_filename : "<unknown>");
    uint32_t line_no = loc.line != 0u ? loc.line : b->cur_line;
    const char *kstr = (kind != NULL) ? kind : "undefined behavior";

    ZeusStr f_sym = intern_rodata_string_aligned(b, zeus_intern(b->interner, file_name), 1u);
    ZeusStr k_sym = intern_rodata_string_aligned(b, zeus_intern(b->interner, kstr), 1u);

    ZeusIrInst *i_f = ir_alloc_inst(b->fn, IR_SYM_ADDR, IR_PTR);
    i_f->sym = f_sym;
    uint32_t a0 = i_f->id;
    ir_append_inst_b(b, a0);

    uint32_t a1 = emit_const_i(b, IR_I32, (uint64_t)line_no);

    ZeusIrInst *i_k = ir_alloc_inst(b->fn, IR_SYM_ADDR, IR_PTR);
    i_k->sym = k_sym;
    uint32_t a2 = i_k->id;
    ir_append_inst_b(b, a2);

    uint32_t ap = zeus_ir_alloc_arg_pool(b->fn, 3u);
    b->fn->arg_pool[ap + 0u] = a0;
    b->fn->arg_pool[ap + 1u] = a1;
    b->fn->arg_pool[ap + 2u] = a2;

    ZeusIrCallInfo *ci = ZEUS_ARENA_NEW(b->arena, ZeusIrCallInfo);
    ci->arg_abis = ZEUS_ARENA_NEW_ARRAY(b->arena, ZeusAbiType, 3u);
    ci->arg_abis[0].kind = ABI_SCALAR;
    ci->arg_abis[0].scalar_ty = IR_PTR;
    ci->arg_abis[0].size = b->target->ptr_size;
    ci->arg_abis[0].align = b->target->ptr_size;
    ci->arg_abis[1].kind = ABI_SCALAR;
    ci->arg_abis[1].scalar_ty = IR_I32;
    ci->arg_abis[1].is_signed = false;
    ci->arg_abis[1].size = 4u;
    ci->arg_abis[1].align = 4u;
    ci->arg_abis[2].kind = ABI_SCALAR;
    ci->arg_abis[2].scalar_ty = IR_PTR;
    ci->arg_abis[2].size = b->target->ptr_size;
    ci->arg_abis[2].align = b->target->ptr_size;
    ci->ret_abi.kind = ABI_SCALAR;
    ci->ret_abi.scalar_ty = IR_VOID;
    ci->fixed_arg_count = 3u;
    ci->is_variadic = false;

    ZeusIrInst *call = ir_alloc_inst(b->fn, IR_CALL, IR_VOID);
    call->sym = zeus_intern(b->interner, "__zeus_ubsan_fail");
    call->arg_start = ap;
    call->arg_count = 3u;
    call->call_ret_ptr = ZEUS_IR_NONE;
    call->call = ci;
    ir_append_inst_b(b, call->id);
}

void emit_ubsan_trap_if(IrBuilder *b, uint32_t cond_i32, ZeusSourceLoc loc, const char *kind) {
    uint32_t fail_bb = ir_new_block(b->fn);
    uint32_t ok_bb = ir_new_block(b->fn);
    uint32_t br_id = emit_inst(b, IR_BR, IR_VOID, cond_i32, fail_bb, ok_bb);
    b->fn->insts[br_id].cmp = 2u; /* expect-false -> cold outline */
    b->cur_bb = fail_bb;
    if ((b->ubsan_flags & ZEUS_UBSAN_TRAP_ONLY) != 0u) {
        (void)emit_inst(b, IR_TRAP, IR_VOID, ZEUS_IR_NONE, ZEUS_IR_NONE, ZEUS_IR_NONE);
    } else {
        emit_ubsan_call_only(b, loc, kind);
        if ((b->ubsan_flags & ZEUS_UBSAN_NO_RECOVER) != 0u) {
            (void)emit_inst(b, IR_TRAP, IR_VOID, ZEUS_IR_NONE, ZEUS_IR_NONE, ZEUS_IR_NONE);
        } else {
            (void)emit_inst(b, IR_JMP, IR_VOID, ok_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);
        }
    }
    b->cur_bb = ok_bb;
}

void emit_ubsan_runtime_helper(IrBuilder *b) {
    ZeusArena *arena = b->arena;
    const ZeusTarget *target = b->target;
    ZeusIrFunc *ir_fn = ZEUS_ARENA_NEW(arena, ZeusIrFunc);
    ir_fn->name = zeus_intern(b->interner, "__zeus_ubsan_fail");
    ir_fn->ret_type = IR_VOID;
    ir_fn->ret_abi.kind = ABI_SCALAR;
    ir_fn->ret_abi.scalar_ty = IR_VOID;
    ir_fn->is_static = (target->os != ZEUS_OS_WASI);
    ir_fn->is_weak = (target->os == ZEUS_OS_WASI);
    ir_fn->is_defined = true;
    ir_fn->is_noinline = true;
    ir_fn->param_count = 3u;
    ir_fn->param_types = ZEUS_ARENA_NEW_ARRAY(arena, ZeusIrType, 3u);
    ir_fn->param_abis = ZEUS_ARENA_NEW_ARRAY(arena, ZeusAbiType, 3u);

    ir_fn->param_types[0] = IR_PTR;
    ir_fn->param_abis[0].kind = ABI_SCALAR;
    ir_fn->param_abis[0].scalar_ty = IR_PTR;
    ir_fn->param_abis[0].size = target->ptr_size;
    ir_fn->param_abis[0].align = target->ptr_size;

    ir_fn->param_types[1] = IR_I32;
    ir_fn->param_abis[1].kind = ABI_SCALAR;
    ir_fn->param_abis[1].scalar_ty = IR_I32;
    ir_fn->param_abis[1].is_signed = false;
    ir_fn->param_abis[1].size = 4u;
    ir_fn->param_abis[1].align = 4u;

    ir_fn->param_types[2] = IR_PTR;
    ir_fn->param_abis[2].kind = ABI_SCALAR;
    ir_fn->param_abis[2].scalar_ty = IR_PTR;
    ir_fn->param_abis[2].size = target->ptr_size;
    ir_fn->param_abis[2].align = target->ptr_size;

    ZeusIrFunc *saved_fn = b->fn;
    uint32_t saved_bb = b->cur_bb;
    bool saved_rec = b->record_lines;
    b->fn = ir_fn;
    b->cur_bb = zeus_ir_new_block(ir_fn);
    b->record_lines = false;

    uint32_t p_file = ZEUS_IR_NONE;
    uint32_t p_line = ZEUS_IR_NONE;
    uint32_t p_kind = ZEUS_IR_NONE;
    for (uint32_t i = 0u; i < 3u; i++) {
        ZeusIrInst *arg_ins = ir_alloc_inst(ir_fn, IR_ARG, ir_fn->param_types[i]);
        arg_ins->imm_u64 = i;
        arg_ins->a = ZEUS_IR_NONE;
        uint32_t aid = arg_ins->id;
        zeus_ir_append_inst(ir_fn, b->cur_bb, aid);
        if (i == 0u) { p_file = aid; }
        else if (i == 1u) { p_line = aid; }
        else { p_kind = aid; }
    }

    ZeusStr fmt_sym = intern_rodata_string_aligned(
        b, zeus_intern(b->interner, "%s:%u: runtime error: %s\n"), 1u);

    if (target->os == ZEUS_OS_DARWIN || target->os == ZEUS_OS_LINUX) {
        uint32_t fd2 = emit_const_i(b, IR_I32, 2u);
        ZeusIrInst *fmt_ins = ir_alloc_inst(ir_fn, IR_SYM_ADDR, IR_PTR);
        fmt_ins->sym = fmt_sym;
        uint32_t fmt_id = fmt_ins->id;
        zeus_ir_append_inst(ir_fn, b->cur_bb, fmt_id);

        ZeusIrCallInfo *ci = ZEUS_ARENA_NEW(arena, ZeusIrCallInfo);
        ci->arg_abis = ZEUS_ARENA_NEW_ARRAY(arena, ZeusAbiType, 5u);
        ci->arg_abis[0].kind = ABI_SCALAR; ci->arg_abis[0].scalar_ty = IR_I32;
        ci->arg_abis[0].is_signed = true; ci->arg_abis[0].size = 4u; ci->arg_abis[0].align = 4u;
        ci->arg_abis[1].kind = ABI_SCALAR; ci->arg_abis[1].scalar_ty = IR_PTR;
        ci->arg_abis[1].size = target->ptr_size; ci->arg_abis[1].align = target->ptr_size;
        ci->arg_abis[2].kind = ABI_SCALAR; ci->arg_abis[2].scalar_ty = IR_PTR;
        ci->arg_abis[2].size = target->ptr_size; ci->arg_abis[2].align = target->ptr_size;
        ci->arg_abis[3].kind = ABI_SCALAR; ci->arg_abis[3].scalar_ty = IR_I32;
        ci->arg_abis[3].is_signed = false; ci->arg_abis[3].size = 4u; ci->arg_abis[3].align = 4u;
        ci->arg_abis[4].kind = ABI_SCALAR; ci->arg_abis[4].scalar_ty = IR_PTR;
        ci->arg_abis[4].size = target->ptr_size; ci->arg_abis[4].align = target->ptr_size;
        ci->ret_abi.kind = ABI_SCALAR; ci->ret_abi.scalar_ty = IR_I32;
        ci->ret_abi.is_signed = true; ci->ret_abi.size = 4u; ci->ret_abi.align = 4u;
        ci->fixed_arg_count = 2u;
        ci->is_variadic = true;

        uint32_t ap = zeus_ir_alloc_arg_pool(ir_fn, 5u);
        ir_fn->arg_pool[ap + 0u] = fd2;
        ir_fn->arg_pool[ap + 1u] = fmt_id;
        ir_fn->arg_pool[ap + 2u] = p_file;
        ir_fn->arg_pool[ap + 3u] = p_line;
        ir_fn->arg_pool[ap + 4u] = p_kind;

        ZeusIrInst *call = ir_alloc_inst(ir_fn, IR_CALL, IR_I32);
        call->sym = zeus_intern(b->interner, "dprintf");
        call->arg_start = ap;
        call->arg_count = 5u;
        call->call_ret_ptr = ZEUS_IR_NONE;
        call->call = ci;
        zeus_ir_append_inst(ir_fn, b->cur_bb, call->id);
    } else if (target->os == ZEUS_OS_WINDOWS) {
        /* FILE *fp = __acrt_iob_func(2); fprintf(fp, fmt, file, line, kind); fflush(fp); */
        uint32_t idx2 = emit_const_i(b, IR_I32, 2u);
        ZeusIrCallInfo *ci_iob = ZEUS_ARENA_NEW(arena, ZeusIrCallInfo);
        ci_iob->arg_abis = ZEUS_ARENA_NEW_ARRAY(arena, ZeusAbiType, 1u);
        ci_iob->arg_abis[0].kind = ABI_SCALAR; ci_iob->arg_abis[0].scalar_ty = IR_I32;
        ci_iob->arg_abis[0].is_signed = false; ci_iob->arg_abis[0].size = 4u; ci_iob->arg_abis[0].align = 4u;
        ci_iob->ret_abi.kind = ABI_SCALAR; ci_iob->ret_abi.scalar_ty = IR_PTR;
        ci_iob->ret_abi.size = target->ptr_size; ci_iob->ret_abi.align = target->ptr_size;
        ci_iob->fixed_arg_count = 1u;

        uint32_t ap_iob = zeus_ir_alloc_arg_pool(ir_fn, 1u);
        ir_fn->arg_pool[ap_iob] = idx2;
        ZeusIrInst *c_iob = ir_alloc_inst(ir_fn, IR_CALL, IR_PTR);
        c_iob->sym = zeus_intern(b->interner, "__acrt_iob_func");
        c_iob->arg_start = ap_iob;
        c_iob->arg_count = 1u;
        c_iob->call_ret_ptr = ZEUS_IR_NONE;
        c_iob->call = ci_iob;
        uint32_t fp_id = c_iob->id;
        zeus_ir_append_inst(ir_fn, b->cur_bb, fp_id);

        ZeusIrInst *fmt_ins = ir_alloc_inst(ir_fn, IR_SYM_ADDR, IR_PTR);
        fmt_ins->sym = fmt_sym;
        uint32_t fmt_id = fmt_ins->id;
        zeus_ir_append_inst(ir_fn, b->cur_bb, fmt_id);

        ZeusIrCallInfo *ci_fp = ZEUS_ARENA_NEW(arena, ZeusIrCallInfo);
        ci_fp->arg_abis = ZEUS_ARENA_NEW_ARRAY(arena, ZeusAbiType, 5u);
        for (uint32_t k = 0u; k < 5u; k++) {
            ci_fp->arg_abis[k].kind = ABI_SCALAR;
            ci_fp->arg_abis[k].scalar_ty = (k == 3u) ? IR_I32 : IR_PTR;
            ci_fp->arg_abis[k].size = (k == 3u) ? 4u : target->ptr_size;
            ci_fp->arg_abis[k].align = (k == 3u) ? 4u : target->ptr_size;
        }
        ci_fp->ret_abi.kind = ABI_SCALAR; ci_fp->ret_abi.scalar_ty = IR_I32;
        ci_fp->ret_abi.is_signed = true; ci_fp->ret_abi.size = 4u; ci_fp->ret_abi.align = 4u;
        ci_fp->fixed_arg_count = 2u;
        ci_fp->is_variadic = true;

        uint32_t ap_fp = zeus_ir_alloc_arg_pool(ir_fn, 5u);
        ir_fn->arg_pool[ap_fp + 0u] = fp_id;
        ir_fn->arg_pool[ap_fp + 1u] = fmt_id;
        ir_fn->arg_pool[ap_fp + 2u] = p_file;
        ir_fn->arg_pool[ap_fp + 3u] = p_line;
        ir_fn->arg_pool[ap_fp + 4u] = p_kind;

        ZeusIrInst *c_fp = ir_alloc_inst(ir_fn, IR_CALL, IR_I32);
        c_fp->sym = zeus_intern(b->interner, "fprintf");
        c_fp->arg_start = ap_fp;
        c_fp->arg_count = 5u;
        c_fp->call_ret_ptr = ZEUS_IR_NONE;
        c_fp->call = ci_fp;
        zeus_ir_append_inst(ir_fn, b->cur_bb, c_fp->id);

        ZeusIrCallInfo *ci_fl = ZEUS_ARENA_NEW(arena, ZeusIrCallInfo);
        ci_fl->arg_abis = ZEUS_ARENA_NEW_ARRAY(arena, ZeusAbiType, 1u);
        ci_fl->arg_abis[0].kind = ABI_SCALAR; ci_fl->arg_abis[0].scalar_ty = IR_PTR;
        ci_fl->arg_abis[0].size = target->ptr_size; ci_fl->arg_abis[0].align = target->ptr_size;
        ci_fl->ret_abi.kind = ABI_SCALAR; ci_fl->ret_abi.scalar_ty = IR_I32;
        ci_fl->ret_abi.is_signed = true; ci_fl->ret_abi.size = 4u; ci_fl->ret_abi.align = 4u;
        ci_fl->fixed_arg_count = 1u;

        uint32_t ap_fl = zeus_ir_alloc_arg_pool(ir_fn, 1u);
        ir_fn->arg_pool[ap_fl] = fp_id;
        ZeusIrInst *c_fl = ir_alloc_inst(ir_fn, IR_CALL, IR_I32);
        c_fl->sym = zeus_intern(b->interner, "fflush");
        c_fl->arg_start = ap_fl;
        c_fl->arg_count = 1u;
        c_fl->call_ret_ptr = ZEUS_IR_NONE;
        c_fl->call = ci_fl;
        zeus_ir_append_inst(ir_fn, b->cur_bb, c_fl->id);
    } else if (target->os == ZEUS_OS_WASI) {
        bool has_fprintf = false;
        bool has_printf = false;
        bool has_stderr = false;
        for (const ZeusIrFunc *f = b->mod->funcs; f != NULL; f = f->next) {
            if (f->name.ptr != NULL) {
                if (strcmp(f->name.ptr, "fprintf") == 0) { has_fprintf = true; }
                else if (strcmp(f->name.ptr, "printf") == 0) { has_printf = true; }
            }
        }
        for (const ZeusIrData *gd = b->mod->globals; gd != NULL; gd = gd->next) {
            if (gd->name.ptr != NULL && strcmp(gd->name.ptr, "stderr") == 0) {
                has_stderr = true;
                break;
            }
        }
        if (has_fprintf && has_stderr) {
            ZeusIrInst *se_addr = ir_alloc_inst(ir_fn, IR_SYM_ADDR, IR_PTR);
            se_addr->sym = zeus_intern(b->interner, "stderr");
            zeus_ir_append_inst(ir_fn, b->cur_bb, se_addr->id);
            uint32_t fp_id = emit_inst(b, IR_LOAD, IR_PTR, se_addr->id, ZEUS_IR_NONE, ZEUS_IR_NONE);

            ZeusIrInst *fmt_ins = ir_alloc_inst(ir_fn, IR_SYM_ADDR, IR_PTR);
            fmt_ins->sym = fmt_sym;
            zeus_ir_append_inst(ir_fn, b->cur_bb, fmt_ins->id);

            ZeusIrCallInfo *ci = ZEUS_ARENA_NEW(arena, ZeusIrCallInfo);
            ci->arg_abis = ZEUS_ARENA_NEW_ARRAY(arena, ZeusAbiType, 5u);
            for (uint32_t k = 0u; k < 5u; k++) {
                ci->arg_abis[k].kind = ABI_SCALAR;
                ci->arg_abis[k].scalar_ty = (k == 3u) ? IR_I32 : IR_PTR;
                ci->arg_abis[k].size = (k == 3u) ? 4u : target->ptr_size;
                ci->arg_abis[k].align = (k == 3u) ? 4u : target->ptr_size;
            }
            ci->ret_abi.kind = ABI_SCALAR; ci->ret_abi.scalar_ty = IR_I32;
            ci->ret_abi.is_signed = true; ci->ret_abi.size = 4u; ci->ret_abi.align = 4u;
            ci->fixed_arg_count = 2u;
            ci->is_variadic = true;

            uint32_t ap = zeus_ir_alloc_arg_pool(ir_fn, 5u);
            ir_fn->arg_pool[ap + 0u] = fp_id;
            ir_fn->arg_pool[ap + 1u] = fmt_ins->id;
            ir_fn->arg_pool[ap + 2u] = p_file;
            ir_fn->arg_pool[ap + 3u] = p_line;
            ir_fn->arg_pool[ap + 4u] = p_kind;

            ZeusIrInst *call = ir_alloc_inst(ir_fn, IR_CALL, IR_I32);
            call->sym = zeus_intern(b->interner, "fprintf");
            call->arg_start = ap;
            call->arg_count = 5u;
            call->call_ret_ptr = ZEUS_IR_NONE;
            call->call = ci;
            zeus_ir_append_inst(ir_fn, b->cur_bb, call->id);
        } else if (has_printf) {
            ZeusIrInst *fmt_ins = ir_alloc_inst(ir_fn, IR_SYM_ADDR, IR_PTR);
            fmt_ins->sym = fmt_sym;
            uint32_t fmt_id = fmt_ins->id;
            zeus_ir_append_inst(ir_fn, b->cur_bb, fmt_id);

            ZeusIrCallInfo *ci = ZEUS_ARENA_NEW(arena, ZeusIrCallInfo);
            ci->arg_abis = ZEUS_ARENA_NEW_ARRAY(arena, ZeusAbiType, 4u);
            for (uint32_t k = 0u; k < 4u; k++) {
                ci->arg_abis[k].kind = ABI_SCALAR;
                ci->arg_abis[k].scalar_ty = (k == 2u) ? IR_I32 : IR_PTR;
                ci->arg_abis[k].size = (k == 2u) ? 4u : target->ptr_size;
                ci->arg_abis[k].align = (k == 2u) ? 4u : target->ptr_size;
            }
            ci->ret_abi.kind = ABI_SCALAR; ci->ret_abi.scalar_ty = IR_I32;
            ci->ret_abi.is_signed = true; ci->ret_abi.size = 4u; ci->ret_abi.align = 4u;
            ci->fixed_arg_count = 1u;
            ci->is_variadic = true;

            uint32_t ap = zeus_ir_alloc_arg_pool(ir_fn, 4u);
            ir_fn->arg_pool[ap + 0u] = fmt_id;
            ir_fn->arg_pool[ap + 1u] = p_file;
            ir_fn->arg_pool[ap + 2u] = p_line;
            ir_fn->arg_pool[ap + 3u] = p_kind;

            ZeusIrInst *call = ir_alloc_inst(ir_fn, IR_CALL, IR_I32);
            call->sym = zeus_intern(b->interner, "printf");
            call->arg_start = ap;
            call->arg_count = 4u;
            call->call_ret_ptr = ZEUS_IR_NONE;
            call->call = ci;
            zeus_ir_append_inst(ir_fn, b->cur_bb, call->id);
        }
    }

    (void)emit_inst(b, IR_RET, IR_VOID, ZEUS_IR_NONE, ZEUS_IR_NONE, ZEUS_IR_NONE);

    b->fn = saved_fn;
    b->cur_bb = saved_bb;
    b->record_lines = saved_rec;

    if (b->mod->funcs_tail == NULL) {
        b->mod->funcs = ir_fn;
        b->mod->funcs_tail = ir_fn;
    } else {
        b->mod->funcs_tail->next = ir_fn;
        b->mod->funcs_tail = ir_fn;
    }
    b->mod->func_count++;
}

void emit_safec_panic_runtime_helper(IrBuilder *b) {
    for (const ZeusIrFunc *f = b->mod->funcs; f != NULL; f = f->next) {
        if (f->is_defined && f->name.ptr != NULL &&
            strcmp(f->name.ptr, "__safec_panic_at") == 0) {
            return;
        }
    }

    ZeusArena *arena = b->arena;
    const ZeusTarget *target = b->target;
    ZeusIrFunc *ir_fn = ZEUS_ARENA_NEW(arena, ZeusIrFunc);
    ir_fn->name = zeus_intern(b->interner, "__safec_panic_at");
    ir_fn->ret_type = IR_VOID;
    ir_fn->ret_abi.kind = ABI_SCALAR;
    ir_fn->ret_abi.scalar_ty = IR_VOID;
    ir_fn->is_static = false;
    ir_fn->is_weak = true;
    ir_fn->is_defined = true;
    ir_fn->is_noinline = true;
    ir_fn->param_count = 4u;
    ir_fn->param_types = ZEUS_ARENA_NEW_ARRAY(arena, ZeusIrType, 4u);
    ir_fn->param_abis = ZEUS_ARENA_NEW_ARRAY(arena, ZeusAbiType, 4u);

    for (uint32_t i = 0u; i < 3u; i++) {
        ir_fn->param_types[i] = IR_PTR;
        ir_fn->param_abis[i].kind = ABI_SCALAR;
        ir_fn->param_abis[i].scalar_ty = IR_PTR;
        ir_fn->param_abis[i].size = target->ptr_size;
        ir_fn->param_abis[i].align = target->ptr_size;
    }
    ir_fn->param_types[3] = IR_I32;
    ir_fn->param_abis[3].kind = ABI_SCALAR;
    ir_fn->param_abis[3].scalar_ty = IR_I32;
    ir_fn->param_abis[3].is_signed = true;
    ir_fn->param_abis[3].size = 4u;
    ir_fn->param_abis[3].align = 4u;

    ZeusIrFunc *saved_fn = b->fn;
    uint32_t saved_bb = b->cur_bb;
    bool saved_rec = b->record_lines;
    b->fn = ir_fn;
    b->cur_bb = zeus_ir_new_block(ir_fn);
    b->record_lines = false;

    uint32_t p_fn = ZEUS_IR_NONE;
    uint32_t p_rsn = ZEUS_IR_NONE;
    uint32_t p_file = ZEUS_IR_NONE;
    uint32_t p_line = ZEUS_IR_NONE;
    for (uint32_t i = 0u; i < 4u; i++) {
        ZeusIrInst *arg_ins = ir_alloc_inst(ir_fn, IR_ARG, ir_fn->param_types[i]);
        arg_ins->imm_u64 = i;
        arg_ins->a = ZEUS_IR_NONE;
        uint32_t aid = arg_ins->id;
        zeus_ir_append_inst(ir_fn, b->cur_bb, aid);
        if (i == 0u) { p_fn = aid; }
        else if (i == 1u) { p_rsn = aid; }
        else if (i == 2u) { p_file = aid; }
        else { p_line = aid; }
    }

    ZeusStr fmt_sym = intern_rodata_string_aligned(
        b, zeus_intern(b->interner, "safec panic: %s:%d in %s: %s\n"), 1u);

    if (target->os == ZEUS_OS_DARWIN || target->os == ZEUS_OS_LINUX) {
        uint32_t fd2 = emit_const_i(b, IR_I32, 2u);
        ZeusIrInst *fmt_ins = ir_alloc_inst(ir_fn, IR_SYM_ADDR, IR_PTR);
        fmt_ins->sym = fmt_sym;
        uint32_t fmt_id = fmt_ins->id;
        zeus_ir_append_inst(ir_fn, b->cur_bb, fmt_id);

        ZeusIrCallInfo *ci = ZEUS_ARENA_NEW(arena, ZeusIrCallInfo);
        ci->arg_abis = ZEUS_ARENA_NEW_ARRAY(arena, ZeusAbiType, 6u);
        ci->arg_abis[0].kind = ABI_SCALAR; ci->arg_abis[0].scalar_ty = IR_I32;
        ci->arg_abis[0].is_signed = true; ci->arg_abis[0].size = 4u; ci->arg_abis[0].align = 4u;
        ci->arg_abis[1].kind = ABI_SCALAR; ci->arg_abis[1].scalar_ty = IR_PTR;
        ci->arg_abis[1].size = target->ptr_size; ci->arg_abis[1].align = target->ptr_size;
        ci->arg_abis[2].kind = ABI_SCALAR; ci->arg_abis[2].scalar_ty = IR_PTR;
        ci->arg_abis[2].size = target->ptr_size; ci->arg_abis[2].align = target->ptr_size;
        ci->arg_abis[3].kind = ABI_SCALAR; ci->arg_abis[3].scalar_ty = IR_I32;
        ci->arg_abis[3].is_signed = true; ci->arg_abis[3].size = 4u; ci->arg_abis[3].align = 4u;
        ci->arg_abis[4].kind = ABI_SCALAR; ci->arg_abis[4].scalar_ty = IR_PTR;
        ci->arg_abis[4].size = target->ptr_size; ci->arg_abis[4].align = target->ptr_size;
        ci->arg_abis[5].kind = ABI_SCALAR; ci->arg_abis[5].scalar_ty = IR_PTR;
        ci->arg_abis[5].size = target->ptr_size; ci->arg_abis[5].align = target->ptr_size;
        ci->ret_abi.kind = ABI_SCALAR; ci->ret_abi.scalar_ty = IR_I32;
        ci->ret_abi.is_signed = true; ci->ret_abi.size = 4u; ci->ret_abi.align = 4u;
        ci->fixed_arg_count = 2u;
        ci->is_variadic = true;

        uint32_t ap = zeus_ir_alloc_arg_pool(ir_fn, 6u);
        ir_fn->arg_pool[ap + 0u] = fd2;
        ir_fn->arg_pool[ap + 1u] = fmt_id;
        ir_fn->arg_pool[ap + 2u] = p_file;
        ir_fn->arg_pool[ap + 3u] = p_line;
        ir_fn->arg_pool[ap + 4u] = p_fn;
        ir_fn->arg_pool[ap + 5u] = p_rsn;

        ZeusIrInst *call = ir_alloc_inst(ir_fn, IR_CALL, IR_I32);
        call->sym = zeus_intern(b->interner, "dprintf");
        call->arg_start = ap;
        call->arg_count = 6u;
        call->call_ret_ptr = ZEUS_IR_NONE;
        call->call = ci;
        zeus_ir_append_inst(ir_fn, b->cur_bb, call->id);
    } else if (target->os == ZEUS_OS_WINDOWS) {
        uint32_t idx2 = emit_const_i(b, IR_I32, 2u);
        ZeusIrCallInfo *ci_iob = ZEUS_ARENA_NEW(arena, ZeusIrCallInfo);
        ci_iob->arg_abis = ZEUS_ARENA_NEW_ARRAY(arena, ZeusAbiType, 1u);
        ci_iob->arg_abis[0].kind = ABI_SCALAR; ci_iob->arg_abis[0].scalar_ty = IR_I32;
        ci_iob->arg_abis[0].is_signed = false; ci_iob->arg_abis[0].size = 4u; ci_iob->arg_abis[0].align = 4u;
        ci_iob->ret_abi.kind = ABI_SCALAR; ci_iob->ret_abi.scalar_ty = IR_PTR;
        ci_iob->ret_abi.size = target->ptr_size; ci_iob->ret_abi.align = target->ptr_size;
        ci_iob->fixed_arg_count = 1u;

        uint32_t ap_iob = zeus_ir_alloc_arg_pool(ir_fn, 1u);
        ir_fn->arg_pool[ap_iob] = idx2;
        ZeusIrInst *c_iob = ir_alloc_inst(ir_fn, IR_CALL, IR_PTR);
        c_iob->sym = zeus_intern(b->interner, "__acrt_iob_func");
        c_iob->arg_start = ap_iob;
        c_iob->arg_count = 1u;
        c_iob->call_ret_ptr = ZEUS_IR_NONE;
        c_iob->call = ci_iob;
        uint32_t fp_id = c_iob->id;
        zeus_ir_append_inst(ir_fn, b->cur_bb, fp_id);

        ZeusIrInst *fmt_ins = ir_alloc_inst(ir_fn, IR_SYM_ADDR, IR_PTR);
        fmt_ins->sym = fmt_sym;
        uint32_t fmt_id = fmt_ins->id;
        zeus_ir_append_inst(ir_fn, b->cur_bb, fmt_id);

        ZeusIrCallInfo *ci_fp = ZEUS_ARENA_NEW(arena, ZeusIrCallInfo);
        ci_fp->arg_abis = ZEUS_ARENA_NEW_ARRAY(arena, ZeusAbiType, 6u);
        for (uint32_t k = 0u; k < 6u; k++) {
            ci_fp->arg_abis[k].kind = ABI_SCALAR;
            ci_fp->arg_abis[k].scalar_ty = (k == 3u) ? IR_I32 : IR_PTR;
            ci_fp->arg_abis[k].is_signed = (k == 3u);
            ci_fp->arg_abis[k].size = (k == 3u) ? 4u : target->ptr_size;
            ci_fp->arg_abis[k].align = (k == 3u) ? 4u : target->ptr_size;
        }
        ci_fp->ret_abi.kind = ABI_SCALAR; ci_fp->ret_abi.scalar_ty = IR_I32;
        ci_fp->ret_abi.is_signed = true; ci_fp->ret_abi.size = 4u; ci_fp->ret_abi.align = 4u;
        ci_fp->fixed_arg_count = 2u;
        ci_fp->is_variadic = true;

        uint32_t ap_fp = zeus_ir_alloc_arg_pool(ir_fn, 6u);
        ir_fn->arg_pool[ap_fp + 0u] = fp_id;
        ir_fn->arg_pool[ap_fp + 1u] = fmt_id;
        ir_fn->arg_pool[ap_fp + 2u] = p_file;
        ir_fn->arg_pool[ap_fp + 3u] = p_line;
        ir_fn->arg_pool[ap_fp + 4u] = p_fn;
        ir_fn->arg_pool[ap_fp + 5u] = p_rsn;

        ZeusIrInst *c_fp = ir_alloc_inst(ir_fn, IR_CALL, IR_I32);
        c_fp->sym = zeus_intern(b->interner, "fprintf");
        c_fp->arg_start = ap_fp;
        c_fp->arg_count = 6u;
        c_fp->call_ret_ptr = ZEUS_IR_NONE;
        c_fp->call = ci_fp;
        zeus_ir_append_inst(ir_fn, b->cur_bb, c_fp->id);

        ZeusIrCallInfo *ci_fl = ZEUS_ARENA_NEW(arena, ZeusIrCallInfo);
        ci_fl->arg_abis = ZEUS_ARENA_NEW_ARRAY(arena, ZeusAbiType, 1u);
        ci_fl->arg_abis[0].kind = ABI_SCALAR; ci_fl->arg_abis[0].scalar_ty = IR_PTR;
        ci_fl->arg_abis[0].size = target->ptr_size; ci_fl->arg_abis[0].align = target->ptr_size;
        ci_fl->ret_abi.kind = ABI_SCALAR; ci_fl->ret_abi.scalar_ty = IR_I32;
        ci_fl->ret_abi.is_signed = true; ci_fl->ret_abi.size = 4u; ci_fl->ret_abi.align = 4u;
        ci_fl->fixed_arg_count = 1u;

        uint32_t ap_fl = zeus_ir_alloc_arg_pool(ir_fn, 1u);
        ir_fn->arg_pool[ap_fl] = fp_id;
        ZeusIrInst *c_fl = ir_alloc_inst(ir_fn, IR_CALL, IR_I32);
        c_fl->sym = zeus_intern(b->interner, "fflush");
        c_fl->arg_start = ap_fl;
        c_fl->arg_count = 1u;
        c_fl->call_ret_ptr = ZEUS_IR_NONE;
        c_fl->call = ci_fl;
        zeus_ir_append_inst(ir_fn, b->cur_bb, c_fl->id);
    }

    ZeusIrCallInfo *ci_ab = ZEUS_ARENA_NEW(arena, ZeusIrCallInfo);
    ci_ab->ret_abi.kind = ABI_SCALAR;
    ci_ab->ret_abi.scalar_ty = IR_VOID;
    ci_ab->fixed_arg_count = 0u;
    ZeusIrInst *c_ab = ir_alloc_inst(ir_fn, IR_CALL, IR_VOID);
    c_ab->sym = zeus_intern(b->interner, "abort");
    c_ab->arg_start = 0u;
    c_ab->arg_count = 0u;
    c_ab->call_ret_ptr = ZEUS_IR_NONE;
    c_ab->call = ci_ab;
    zeus_ir_append_inst(ir_fn, b->cur_bb, c_ab->id);

    (void)emit_inst(b, IR_RET, IR_VOID, ZEUS_IR_NONE, ZEUS_IR_NONE, ZEUS_IR_NONE);

    b->fn = saved_fn;
    b->cur_bb = saved_bb;
    b->record_lines = saved_rec;

    if (b->mod->funcs_tail == NULL) {
        b->mod->funcs = ir_fn;
        b->mod->funcs_tail = ir_fn;
    } else {
        b->mod->funcs_tail->next = ir_fn;
        b->mod->funcs_tail = ir_fn;
    }
    b->mod->func_count++;
}

void emit_safec_null_check(IrBuilder *b, uint32_t ptr_val, ZeusSourceLoc loc) {
    uint32_t null_p = emit_const_i(b, IR_PTR, 0u);
    uint32_t is_null = emit_icmp(b, IR_CMP_EQ, ptr_val, null_p);
    emit_safec_trap_if(b, is_null, "null pointer dereference", loc);
}

void emit_safec_bounds_check(IrBuilder *b, uint32_t ptr, uint32_t lo, uint32_t hi,
                                    uint64_t access_bytes, ZeusSourceLoc loc) {
    ZeusIrType pi = b->target->ptr_size == 8u ? IR_I64 : IR_I32;
    uint64_t sz = access_bytes > 0u ? access_bytes : 1u;
    uint32_t p_i = emit_inst(b, IR_PTRTOINT, pi, ptr, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t lo_i = emit_inst(b, IR_PTRTOINT, pi, lo, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t hi_i = emit_inst(b, IR_PTRTOINT, pi, hi, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t sz_c = emit_const_i(b, pi, sz);
    uint32_t end_i = emit_inst(b, IR_ADD, pi, p_i, sz_c, ZEUS_IR_NONE);
    uint32_t c_null = emit_icmp(b, IR_CMP_EQ, p_i, emit_const_i(b, pi, 0u));
    uint32_t c_lo = emit_icmp(b, IR_CMP_ULT, p_i, lo_i);
    uint32_t c_hi = emit_icmp(b, IR_CMP_UGT, end_i, hi_i);
    uint32_t c_ov = emit_icmp(b, IR_CMP_ULT, end_i, p_i);
    uint32_t b1 = emit_inst(b, IR_OR, IR_I32, c_null, c_lo, ZEUS_IR_NONE);
    uint32_t b2 = emit_inst(b, IR_OR, IR_I32, c_hi, c_ov, ZEUS_IR_NONE);
    uint32_t bad = emit_inst(b, IR_OR, IR_I32, b1, b2, ZEUS_IR_NONE);
    emit_safec_trap_if(b, bad, "out-of-bounds memory access", loc);
}

uint32_t emit_safec_count_to_pi(IrBuilder *b, uint32_t cnt_val, const ZeusType *cnt_ty,
                                       uint32_t not_null, bool allow_null, ZeusSourceLoc loc) {
    ZeusIrType pi = b->target->ptr_size == 8u ? IR_I64 : IR_I32;
    ZeusIrType c_ir = b->fn->insts[cnt_val].type;
    if (!zeus_ir_type_is_int(c_ir)) {
        return emit_const_i(b, pi, 0u);
    }
    if (cnt_ty != NULL && !cnt_ty->is_unsigned) {
        uint32_t neg = emit_icmp(b, IR_CMP_SLT, cnt_val, emit_const_i(b, c_ir, 0u));
        uint32_t trap_c = allow_null ? emit_inst(b, IR_AND, IR_I32, neg, not_null, ZEUS_IR_NONE) : neg;
        emit_safec_trap_if(b, trap_c, "negative buffer count", loc);
    }
    uint32_t cnt_w = cnt_val;
    if (c_ir != pi) {
        uint32_t cb = zeus_ir_type_bits(c_ir, b->target);
        uint32_t pb = zeus_ir_type_bits(pi, b->target);
        if (cb < pb) {
            cnt_w = emit_inst(b, (cnt_ty == NULL || cnt_ty->is_unsigned) ? IR_ZEXT : IR_SEXT,
                              pi, cnt_val, ZEUS_IR_NONE, ZEUS_IR_NONE);
        } else if (cb > pb) {
            uint32_t hi_bits = emit_inst(b, IR_LSHR, c_ir, cnt_val,
                                         emit_const_i(b, c_ir, (uint64_t)pb), ZEUS_IR_NONE);
            uint32_t trunc_ov = emit_icmp(b, IR_CMP_NE, hi_bits, emit_const_i(b, c_ir, 0u));
            uint32_t trap_t = allow_null ? emit_inst(b, IR_AND, IR_I32, trunc_ov, not_null, ZEUS_IR_NONE)
                                         : trunc_ov;
            emit_safec_trap_if(b, trap_t, "buffer count width overflow", loc);
            cnt_w = emit_inst(b, IR_TRUNC, pi, cnt_val, ZEUS_IR_NONE, ZEUS_IR_NONE);
        }
    }
    return cnt_w;
}

uint32_t emit_safec_hi_from_count(IrBuilder *b, uint32_t base_ptr, uint32_t cnt_val,
                                         const ZeusType *cnt_ty, uint64_t elem_sz,
                                         bool allow_null, ZeusSourceLoc loc) {
    ZeusIrType pi = b->target->ptr_size == 8u ? IR_I64 : IR_I32;
    uint32_t p_i = emit_inst(b, IR_PTRTOINT, pi, base_ptr, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t is_null = emit_icmp(b, IR_CMP_EQ, p_i, emit_const_i(b, pi, 0u));
    uint32_t not_null = emit_icmp(b, IR_CMP_NE, p_i, emit_const_i(b, pi, 0u));

    uint32_t cnt_w = emit_safec_count_to_pi(b, cnt_val, cnt_ty, not_null, allow_null, loc);
    uint64_t max_u = (pi == IR_I64) ? UINT64_MAX : (uint64_t)UINT32_MAX;
    uint32_t byte_len = cnt_w;
    if (elem_sz > 1u) {
        uint32_t max_cnt = emit_const_i(b, pi, max_u / elem_sz);
        uint32_t mul_ov = emit_icmp(b, IR_CMP_UGT, cnt_w, max_cnt);
        uint32_t trap_m = allow_null ? emit_inst(b, IR_AND, IR_I32, mul_ov, not_null, ZEUS_IR_NONE) : mul_ov;
        emit_safec_trap_if(b, trap_m, "buffer size multiplication overflow", loc);
        byte_len = emit_inst(b, IR_MUL, pi, cnt_w, emit_const_i(b, pi, elem_sz), ZEUS_IR_NONE);
    }
    uint32_t hi_i = emit_inst(b, IR_ADD, pi, p_i, byte_len, ZEUS_IR_NONE);
    uint32_t add_ov = emit_icmp(b, IR_CMP_ULT, hi_i, p_i);
    uint32_t trap_a = allow_null ? emit_inst(b, IR_AND, IR_I32, add_ov, not_null, ZEUS_IR_NONE) : add_ov;
    emit_safec_trap_if(b, trap_a, "buffer end pointer overflow", loc);
    uint32_t hi_p = emit_inst(b, IR_INTTOPTR, IR_PTR, hi_i, ZEUS_IR_NONE, ZEUS_IR_NONE);
    if (allow_null) {
        hi_p = emit_inst(b, IR_SELECT, IR_PTR, is_null, emit_const_i(b, IR_PTR, 0u), hi_p);
    }
    return hi_p;
}

uint32_t emit_safec_hi_from_mul(IrBuilder *b, uint32_t base_ptr,
                                       uint32_t a_val, const ZeusType *a_ty,
                                       uint32_t b_val, const ZeusType *b_ty,
                                       bool allow_null, ZeusSourceLoc loc) {
    ZeusIrType pi = b->target->ptr_size == 8u ? IR_I64 : IR_I32;
    uint32_t p_i = emit_inst(b, IR_PTRTOINT, pi, base_ptr, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t is_null = emit_icmp(b, IR_CMP_EQ, p_i, emit_const_i(b, pi, 0u));
    uint32_t not_null = emit_icmp(b, IR_CMP_NE, p_i, emit_const_i(b, pi, 0u));

    uint32_t aw = emit_safec_count_to_pi(b, a_val, a_ty, not_null, allow_null, loc);
    uint32_t bw = emit_safec_count_to_pi(b, b_val, b_ty, not_null, allow_null, loc);

    uint32_t mul_ov = ZEUS_IR_NONE;
    uint32_t byte_len = ZEUS_IR_NONE;
    if (pi == IR_I64) {
        uint32_t mul_hi = emit_inst(b, IR_UMULH, IR_I64, aw, bw, ZEUS_IR_NONE);
        mul_ov = emit_icmp(b, IR_CMP_NE, mul_hi, emit_const_i(b, IR_I64, 0u));
        byte_len = emit_inst(b, IR_MUL, IR_I64, aw, bw, ZEUS_IR_NONE);
    } else {
        uint32_t aw64 = emit_inst(b, IR_ZEXT, IR_I64, aw, ZEUS_IR_NONE, ZEUS_IR_NONE);
        uint32_t bw64 = emit_inst(b, IR_ZEXT, IR_I64, bw, ZEUS_IR_NONE, ZEUS_IR_NONE);
        uint32_t prod64 = emit_inst(b, IR_MUL, IR_I64, aw64, bw64, ZEUS_IR_NONE);
        uint32_t hi32 = emit_inst(b, IR_LSHR, IR_I64, prod64, emit_const_i(b, IR_I64, 32u), ZEUS_IR_NONE);
        mul_ov = emit_icmp(b, IR_CMP_NE, hi32, emit_const_i(b, IR_I64, 0u));
        byte_len = emit_inst(b, IR_TRUNC, IR_I32, prod64, ZEUS_IR_NONE, ZEUS_IR_NONE);
    }
    uint32_t trap_m = allow_null ? emit_inst(b, IR_AND, IR_I32, mul_ov, not_null, ZEUS_IR_NONE) : mul_ov;
    emit_safec_trap_if(b, trap_m, "buffer size multiplication overflow", loc);

    uint32_t hi_i = emit_inst(b, IR_ADD, pi, p_i, byte_len, ZEUS_IR_NONE);
    uint32_t add_ov = emit_icmp(b, IR_CMP_ULT, hi_i, p_i);
    uint32_t trap_a = allow_null ? emit_inst(b, IR_AND, IR_I32, add_ov, not_null, ZEUS_IR_NONE) : add_ov;
    emit_safec_trap_if(b, trap_a, "buffer end pointer overflow", loc);
    uint32_t hi_p = emit_inst(b, IR_INTTOPTR, IR_PTR, hi_i, ZEUS_IR_NONE, ZEUS_IR_NONE);
    if (allow_null) {
        hi_p = emit_inst(b, IR_SELECT, IR_PTR, is_null, emit_const_i(b, IR_PTR, 0u), hi_p);
    }
    return hi_p;
}

uint32_t emit_safec_single_hi(IrBuilder *b, uint32_t ptr, uint64_t esz) {
    uint64_t sz = esz > 0u ? esz : 1u;
    ZeusIrType pi = b->target->ptr_size == 8u ? IR_I64 : IR_I32;
    uint32_t p_i = emit_inst(b, IR_PTRTOINT, pi, ptr, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t is_null = emit_icmp(b, IR_CMP_EQ, p_i, emit_const_i(b, pi, 0u));
    uint32_t hi_i = emit_inst(b, IR_ADD, pi, p_i, emit_const_i(b, pi, sz), ZEUS_IR_NONE);
    uint32_t wrap = emit_icmp(b, IR_CMP_ULT, hi_i, p_i);
    uint32_t bad = emit_inst(b, IR_OR, IR_I32, is_null, wrap, ZEUS_IR_NONE);
    uint32_t hi_p = emit_inst(b, IR_INTTOPTR, IR_PTR, hi_i, ZEUS_IR_NONE, ZEUS_IR_NONE);
    return emit_inst(b, IR_SELECT, IR_PTR, bad, emit_const_i(b, IR_PTR, 0u), hi_p);
}

void emit_safec_strnlen_check(IrBuilder *b, const ScWidePtr *w,
                              uint32_t maxlen_val, const ZeusType *maxlen_ty,
                              ZeusSourceLoc loc) {
    if (w == NULL || !w->has_bounds) { return; }
    ZeusIrType pi = b->target->ptr_size == 8u ? IR_I64 : IR_I32;
    uint32_t p_i = emit_inst(b, IR_PTRTOINT, pi, w->ptr, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t lo_i = emit_inst(b, IR_PTRTOINT, pi, w->lo, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t hi_i = emit_inst(b, IR_PTRTOINT, pi, w->hi, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t bad_lo = emit_icmp(b, IR_CMP_ULT, p_i, lo_i);
    emit_safec_trap_if(b, bad_lo, "out-of-bounds memory access", loc);

    uint32_t maxlen_w = emit_safec_count_to_pi(b, maxlen_val, maxlen_ty,
                                               emit_const_i(b, IR_I32, 1u), false, loc);
    uint32_t ok_order = emit_icmp(b, IR_CMP_UGE, hi_i, p_i);
    uint32_t avail = emit_inst(b, IR_SUB, pi, hi_i, p_i, ZEUS_IR_NONE);
    uint32_t len_fits = emit_icmp(b, IR_CMP_ULE, maxlen_w, avail);
    uint32_t safe_by_len = emit_inst(b, IR_AND, IR_I32, ok_order, len_fits, ZEUS_IR_NONE);

    uint32_t cont_bb = ir_new_block(b->fn);
    uint32_t scan_bb = ir_new_block(b->fn);
    (void)emit_inst(b, IR_BR, IR_VOID, safe_by_len, cont_bb, scan_bb);

    b->cur_bb = scan_bb;
    (void)emit_safec_nt_scan(b, w, loc);
    (void)emit_inst(b, IR_JMP, IR_VOID, cont_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);

    b->cur_bb = cont_bb;
}

void emit_safec_mem_call_checks(IrBuilder *b, const char *mem_fn,
                                const ScWidePtr *arg_wides,
                                const uint32_t *arg_vals,
                                const ZeusExpr *const *arg_exprs,
                                uint32_t n, ZeusSourceLoc loc) {
    if (mem_fn == NULL || arg_wides == NULL || arg_vals == NULL || arg_exprs == NULL || n < 3u) {
        return;
    }
    const char *base = mem_fn;
    if (strncmp(base, "__builtin_", 10u) == 0) {
        base += 10;
    }
    uint32_t check_cnt = 0u;
    if (strcmp(base, "memcpy") == 0 || strcmp(base, "memmove") == 0 ||
        strcmp(base, "memcmp") == 0) {
        check_cnt = 2u;
    } else if (strcmp(base, "memset") == 0) {
        check_cnt = 1u;
    } else {
        return;
    }

    ZeusIrType pi = b->target->ptr_size == 8u ? IR_I64 : IR_I32;
    uint32_t len_val = arg_vals[2];
    const ZeusType *len_ty = arg_exprs[2]->type;

    for (uint32_t i = 0u; i < check_cnt; i++) {
        if (!arg_wides[i].has_bounds) { continue; }
        if ((arg_exprs[i]->safec_flags & SC_EXPR_BOUNDS_PROVEN) != 0u) { continue; }
        uint32_t req_hi = emit_safec_hi_from_count(b, arg_wides[i].ptr, len_val, len_ty,
                                                   1u, false, arg_exprs[i]->loc);
        uint32_t p_i = emit_inst(b, IR_PTRTOINT, pi, arg_wides[i].ptr, ZEUS_IR_NONE, ZEUS_IR_NONE);
        uint32_t lo_i = emit_inst(b, IR_PTRTOINT, pi, arg_wides[i].lo, ZEUS_IR_NONE, ZEUS_IR_NONE);
        uint32_t hi_i = emit_inst(b, IR_PTRTOINT, pi, arg_wides[i].hi, ZEUS_IR_NONE, ZEUS_IR_NONE);
        uint32_t rhi_i = emit_inst(b, IR_PTRTOINT, pi, req_hi, ZEUS_IR_NONE, ZEUS_IR_NONE);
        uint32_t bad_lo = emit_icmp(b, IR_CMP_ULT, p_i, lo_i);
        uint32_t bad_hi = emit_icmp(b, IR_CMP_UGT, rhi_i, hi_i);
        uint32_t bad = emit_inst(b, IR_OR, IR_I32, bad_lo, bad_hi, ZEUS_IR_NONE);
        emit_safec_trap_if(b, bad, "memory operation out of bounds", loc);
    }
}

uint32_t emit_safec_nt_scan_unbounded(IrBuilder *b, uint32_t ptr, bool include_nul) {
    ZeusIrType pi = b->target->ptr_size == 8u ? IR_I64 : IR_I32;
    uint32_t cur_slot = emit_alloca_entry(b, b->target->ptr_size, b->target->ptr_size);
    (void)emit_inst(b, IR_STORE, IR_VOID, cur_slot, ptr, ZEUS_IR_NONE);

    uint32_t p_i = emit_inst(b, IR_PTRTOINT, pi, ptr, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t is_null = emit_icmp(b, IR_CMP_EQ, p_i, emit_const_i(b, pi, 0u));

    uint32_t loop_bb = ir_new_block(b->fn);
    uint32_t step_bb = ir_new_block(b->fn);
    uint32_t nul_bb = ir_new_block(b->fn);
    uint32_t done_bb = ir_new_block(b->fn);
    (void)emit_inst(b, IR_BR, IR_VOID, is_null, done_bb, loop_bb);

    b->cur_bb = loop_bb;
    uint32_t cur_p = emit_inst(b, IR_LOAD, IR_PTR, cur_slot, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t ch = emit_inst(b, IR_LOAD, IR_I8, cur_p, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t is_nul = emit_icmp(b, IR_CMP_EQ, ch, emit_const_i(b, IR_I8, 0u));
    (void)emit_inst(b, IR_BR, IR_VOID, is_nul, nul_bb, step_bb);

    b->cur_bb = step_bb;
    uint32_t cur_i = emit_inst(b, IR_PTRTOINT, pi, cur_p, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t next_i = emit_inst(b, IR_ADD, pi, cur_i, emit_const_i(b, pi, 1u), ZEUS_IR_NONE);
    uint32_t next_p = emit_inst(b, IR_INTTOPTR, IR_PTR, next_i, ZEUS_IR_NONE, ZEUS_IR_NONE);
    (void)emit_inst(b, IR_STORE, IR_VOID, cur_slot, next_p, ZEUS_IR_NONE);
    (void)emit_inst(b, IR_JMP, IR_VOID, loop_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);

    b->cur_bb = nul_bb;
    if (include_nul) {
        uint32_t end_i = emit_inst(b, IR_PTRTOINT, pi, cur_p, ZEUS_IR_NONE, ZEUS_IR_NONE);
        uint32_t end_next = emit_inst(b, IR_ADD, pi, end_i, emit_const_i(b, pi, 1u), ZEUS_IR_NONE);
        uint32_t end_p = emit_inst(b, IR_INTTOPTR, IR_PTR, end_next, ZEUS_IR_NONE, ZEUS_IR_NONE);
        (void)emit_inst(b, IR_STORE, IR_VOID, cur_slot, end_p, ZEUS_IR_NONE);
    }
    (void)emit_inst(b, IR_JMP, IR_VOID, done_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);

    b->cur_bb = done_bb;
    return emit_inst(b, IR_LOAD, IR_PTR, cur_slot, ZEUS_IR_NONE, ZEUS_IR_NONE);
}

uint32_t emit_safec_nt_scan(IrBuilder *b, const ScWidePtr *w, ZeusSourceLoc loc) {
    ZeusIrType pi = b->target->ptr_size == 8u ? IR_I64 : IR_I32;
    uint32_t p_i = emit_inst(b, IR_PTRTOINT, pi, w->ptr, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t lo_i = emit_inst(b, IR_PTRTOINT, pi, w->lo, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t hi_i = emit_inst(b, IR_PTRTOINT, pi, w->hi, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t b_lo = emit_icmp(b, IR_CMP_ULT, p_i, lo_i);
    uint32_t b_hi = emit_icmp(b, IR_CMP_UGE, p_i, hi_i);
    uint32_t bad0 = emit_inst(b, IR_OR, IR_I32, b_lo, b_hi, ZEUS_IR_NONE);
    emit_safec_trap_if(b, bad0, "null-terminated buffer start out of bounds", loc);

    uint32_t cur_slot = emit_alloca_entry(b, b->target->ptr_size, b->target->ptr_size);
    (void)emit_inst(b, IR_STORE, IR_VOID, cur_slot, w->ptr, ZEUS_IR_NONE);

    uint32_t hdr_bb = ir_new_block(b->fn);
    uint32_t step_bb = ir_new_block(b->fn);
    uint32_t done_bb = ir_new_block(b->fn);
    (void)emit_inst(b, IR_JMP, IR_VOID, hdr_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);

    b->cur_bb = hdr_bb;
    uint32_t cur_p = emit_inst(b, IR_LOAD, IR_PTR, cur_slot, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t cur_i = emit_inst(b, IR_PTRTOINT, pi, cur_p, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t at_hi = emit_icmp(b, IR_CMP_UGE, cur_i, hi_i);
    emit_safec_trap_if(b, at_hi, "missing NUL terminator within buffer bounds", loc);
    uint32_t ch = emit_inst(b, IR_LOAD, IR_I8, cur_p, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t is_nul = emit_icmp(b, IR_CMP_EQ, ch, emit_const_i(b, IR_I8, 0u));
    (void)emit_inst(b, IR_BR, IR_VOID, is_nul, done_bb, step_bb);

    b->cur_bb = step_bb;
    uint32_t next_i = emit_inst(b, IR_ADD, pi, cur_i, emit_const_i(b, pi, 1u), ZEUS_IR_NONE);
    uint32_t next_p = emit_inst(b, IR_INTTOPTR, IR_PTR, next_i, ZEUS_IR_NONE, ZEUS_IR_NONE);
    (void)emit_inst(b, IR_STORE, IR_VOID, cur_slot, next_p, ZEUS_IR_NONE);
    (void)emit_inst(b, IR_JMP, IR_VOID, hdr_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);

    b->cur_bb = done_bb;
    return emit_inst(b, IR_LOAD, IR_PTR, cur_slot, ZEUS_IR_NONE, ZEUS_IR_NONE);
}

bool safec_type_is_nt_ptr(const ZeusType *ty) {
    if (ty == NULL || ty->kind != TY_PTR) { return false; }
    if (ty->safec != NULL) {
        if (ty->safec->is_null_terminated) { return true; }
        if (ty->safec->bounds_kind == SC_BND_TERMINATED_BY && ty->safec->terminated_val == 0) {
            return true;
        }
        if (ty->safec->bounds_kind != SC_BND_DEFAULT) { return false; }
    }
    return ty->base != NULL && ty->base->kind == TY_CHAR && ty->base->is_const;
}

bool safec_type_is_nullable(const ZeusType *ty) {
    if (ty == NULL || ty->kind != TY_PTR || ty->safec == NULL) {
        return false;
    }
    if (ty->safec->nullability == SC_NULL_NULLABLE) {
        return true;
    }
    return ty->safec->bounds_kind == SC_BND_COUNTED_BY_OR_NULL ||
           ty->safec->bounds_kind == SC_BND_SIZED_BY_OR_NULL;
}

bool safec_is_counted_or_sized(uint8_t bk) {
    return bk == SC_BND_COUNTED_BY || bk == SC_BND_COUNTED_BY_OR_NULL ||
           bk == SC_BND_SIZED_BY || bk == SC_BND_SIZED_BY_OR_NULL;
}

bool safec_meta_eval_const_count(const ZeusSafeCTypeMeta *m, uint64_t *out_val,
                                        const ZeusType **out_ty) {
    if (m == NULL || !safec_is_counted_or_sized(m->bounds_kind) || m->bounds_expr == NULL) {
        return false;
    }
    int64_t cv = 0;
    if (!zeus_eval_const_int(m->bounds_expr, NULL, &cv)) {
        return false;
    }
    *out_val = (uint64_t)cv;
    if (out_ty != NULL) {
        *out_ty = m->bounds_expr->type;
    }
    return true;
}

uint32_t emit_safec_hi_from_const_meta(IrBuilder *b, uint32_t base_ptr,
                                              const ZeusType *ptr_ty,
                                              const ZeusSafeCTypeMeta *m,
                                              uint64_t const_cnt, const ZeusType *cnt_ty,
                                              ZeusSourceLoc loc) {
    ZeusIrType c_ir = (cnt_ty != NULL && zeus_type_is_integer(cnt_ty) && !is_int128(cnt_ty))
                          ? ast_type_to_ir(cnt_ty)
                          : (b->target->ptr_size == 8u ? IR_I64 : IR_I32);
    uint32_t cv = emit_const_i(b, c_ir, const_cnt);
    uint64_t esz = (m->bounds_kind == SC_BND_SIZED_BY ||
                    m->bounds_kind == SC_BND_SIZED_BY_OR_NULL)
                       ? 1u
                       : (ptr_ty != NULL && ptr_ty->base != NULL && ptr_ty->base->size > 0u
                              ? ptr_ty->base->size : 1u);
    bool or_null = (m->bounds_kind == SC_BND_COUNTED_BY_OR_NULL ||
                    m->bounds_kind == SC_BND_SIZED_BY_OR_NULL ||
                    m->nullability == SC_NULL_NULLABLE);
    return emit_safec_hi_from_count(b, base_ptr, cv, cnt_ty, esz, or_null, loc);
}

bool safec_is_strto_func(const ZeusExpr *callee) {
    if (callee == NULL || callee->kind != EXPR_FUNC_REF || callee->func_ref == NULL) {
        return false;
    }
    const char *cn = callee->func_ref->name.ptr;
    if (cn == NULL || cn[0] != 's' || cn[1] != 't' || cn[2] != 'r' ||
        cn[3] != 't' || cn[4] != 'o') {
        return false;
    }
    return strcmp(cn, "strtol") == 0 || strcmp(cn, "strtoul") == 0 ||
           strcmp(cn, "strtoll") == 0 || strcmp(cn, "strtoull") == 0 ||
           strcmp(cn, "strtod") == 0 || strcmp(cn, "strtof") == 0 ||
           strcmp(cn, "strtold") == 0;
}

const ZeusVar *safec_out_param_wide_var(const IrBuilder *b, const ZeusExpr *arg) {
    if (b->local_lo_allocas == NULL || arg == NULL) {
        return NULL;
    }
    const ZeusExpr *cur = arg;
    while (cur != NULL && cur->kind == EXPR_CAST &&
           cur->type != NULL && cur->type->kind == TY_PTR &&
           cur->cast.operand != NULL && cur->cast.operand->type != NULL &&
           cur->cast.operand->type->kind == TY_PTR) {
        cur = cur->cast.operand;
    }
    if (cur == NULL || cur->kind != EXPR_UNARY || cur->unary.op != UN_ADDR ||
        cur->unary.operand == NULL || cur->unary.operand->kind != EXPR_VAR ||
        cur->unary.operand->var == NULL) {
        return NULL;
    }
    const ZeusVar *v = cur->unary.operand->var;
    if (v->static_global != NULL || v->id >= b->local_count ||
        b->local_lo_allocas[v->id] == ZEUS_IR_NONE) {
        return NULL;
    }
    return v;
}

#define SC_SINGLE_MAX_EDGES 512u

typedef struct ScSingleScan {
    uint8_t *needs_wide;
    const ZeusType **var_types;
    uint32_t lim;
    uint32_t edge_dst[SC_SINGLE_MAX_EDGES];
    uint32_t edge_src[SC_SINGLE_MAX_EDGES];
    uint32_t edge_cnt;
} ScSingleScan;

static bool sc_type_is_plain_single_ptr(const ZeusType *ty, const ZeusSafeCTypeMeta *meta_override,
                                        uint64_t min_base_sz) {
    if (ty == NULL || ty->kind != TY_PTR || ty->is_atomic) { return false; }
    if (ty->base == NULL || ty->base->kind == TY_VOID || ty->base->kind == TY_FUNC ||
        ty->base->size == 0u || ty->base->size < min_base_sz) {
        return false;
    }
    if (safec_type_is_nt_ptr(ty)) { return false; }
    const ZeusSafeCTypeMeta *m = (meta_override != NULL) ? meta_override : ty->safec;
    if (m != NULL) {
        if (m->bounds_kind != SC_BND_DEFAULT && m->bounds_kind != SC_BND_SINGLE) {
            return false;
        }
        uint64_t dummy_cnt = 0u;
        const ZeusType *dummy_ty = NULL;
        if (m->bounds_ref_param >= 0 || m->bounds_ref_field != NULL ||
            safec_meta_eval_const_count(m, &dummy_cnt, &dummy_ty)) {
            return false;
        }
    }
    return true;
}

static bool sc_rhs_is_single_or_null(ScSingleScan *sc, uint32_t dst_id, const ZeusExpr *e,
                                     uint64_t req_sz, uint32_t depth) {
    if (e == NULL || depth > 16u) { return false; }
    if (e->kind == EXPR_INT_LIT && e->int_val == 0u) { return true; }
    if (e->kind == EXPR_CAST) {
        const ZeusExpr *op = e->cast.operand;
        if (op == NULL) { return false; }
        if (op->kind == EXPR_INT_LIT && op->int_val == 0u) { return true; }
        if (sc_type_is_plain_single_ptr(op->type, NULL, req_sz)) {
            return sc_rhs_is_single_or_null(sc, dst_id, op, req_sz, depth + 1u);
        }
        return false;
    }
    if (e->kind == EXPR_COMMA) {
        return sc_rhs_is_single_or_null(sc, dst_id, e->comma.rhs, req_sz, depth + 1u);
    }
    if (e->kind == EXPR_TERNARY) {
        return sc_rhs_is_single_or_null(sc, dst_id, e->ternary.then_expr, req_sz, depth + 1u) &&
               sc_rhs_is_single_or_null(sc, dst_id, e->ternary.else_expr, req_sz, depth + 1u);
    }
    if (e->kind == EXPR_SAFEC_TAKE) {
        return sc_rhs_is_single_or_null(sc, dst_id, e->safec_take.lval, req_sz, depth + 1u);
    }
    if (e->kind == EXPR_MEMBER) {
        return sc_type_is_plain_single_ptr(e->type, NULL, req_sz);
    }
    if (e->kind == EXPR_GLOBAL) {
        return sc_type_is_plain_single_ptr(e->type, NULL, req_sz);
    }
    if (e->kind == EXPR_VAR && e->var != NULL) {
        if (!sc_type_is_plain_single_ptr(e->type, NULL, req_sz)) { return false; }
        if (e->var->static_global != NULL) { return true; }
        uint32_t sid = e->var->id;
        if (sid >= sc->lim || sc->needs_wide[sid] != 0u) { return false; }
        if (sid == dst_id) { return true; }
        if (sc->edge_cnt >= SC_SINGLE_MAX_EDGES) { return false; }
        sc->edge_dst[sc->edge_cnt] = dst_id;
        sc->edge_src[sc->edge_cnt] = sid;
        sc->edge_cnt++;
        return true;
    }
    if (e->kind == EXPR_UNARY && e->unary.op == UN_ADDR && !e->unary.is_decay) {
        const ZeusExpr *op = e->unary.operand;
        if (op == NULL || op->type == NULL || op->type->kind == TY_ARRAY ||
            op->type->size < req_sz) {
            return false;
        }
        if (op->kind == EXPR_UNARY && op->unary.op == UN_DEREF) {
            return false;
        }
        return true;
    }
    if (e->kind == EXPR_CALL && e->type != NULL && e->type->kind == TY_PTR) {
        const ZeusFunc *cf = (e->call.callee != NULL && e->call.callee->kind == EXPR_FUNC_REF)
                                 ? e->call.callee->func_ref : NULL;
        const char *cn = (cf != NULL) ? cf->name.ptr : NULL;
        if (cn != NULL &&
            (strcmp(cn, "malloc") == 0 || strcmp(cn, "calloc") == 0 ||
             strcmp(cn, "realloc") == 0 || strcmp(cn, "aligned_alloc") == 0 ||
             strcmp(cn, "strdup") == 0 || strcmp(cn, "strndup") == 0)) {
            return false;
        }
        if (cf != NULL && cf->safec != NULL && cf->safec->has_alloc_size) {
            return false;
        }
        const ZeusType *callee_fty = NULL;
        if (cf != NULL) {
            callee_fty = cf->type;
        } else if (e->call.callee != NULL && e->call.callee->type != NULL) {
            callee_fty = (e->call.callee->type->kind == TY_PTR &&
                          e->call.callee->type->base != NULL &&
                          e->call.callee->type->base->kind == TY_FUNC)
                             ? e->call.callee->type->base : e->call.callee->type;
        }
        const ZeusSafeCTypeMeta *rm = (e->type->safec != NULL)
                                          ? e->type->safec
                                          : ((callee_fty != NULL && callee_fty->ret != NULL)
                                                 ? callee_fty->ret->safec : NULL);
        return sc_type_is_plain_single_ptr(e->type, rm, req_sz);
    }
    return false;
}

static void sc_check_assign_rhs(ScSingleScan *sc, uint32_t dst_id, const ZeusExpr *rhs) {
    if (dst_id >= sc->lim || sc->needs_wide[dst_id] != 0u) { return; }
    const ZeusType *dty = sc->var_types[dst_id];
    if (dty == NULL || dty->kind != TY_PTR || dty->base == NULL || dty->base->size == 0u) {
        sc->needs_wide[dst_id] = 1u;
        return;
    }
    if (!sc_rhs_is_single_or_null(sc, dst_id, rhs, dty->base->size, 0u)) {
        sc->needs_wide[dst_id] = 1u;
    }
}

static void scan_mut_expr(ScSingleScan *sc, const ZeusExpr *e);
static void scan_mut_stmt(ScSingleScan *sc, const ZeusStmt *st);

static void scan_mut_init(ScSingleScan *sc, const ZeusInit *in) {
    if (in == NULL) { return; }
    if (in->kind == INIT_EXPR) {
        scan_mut_expr(sc, in->expr);
    } else if (in->kind == INIT_LIST) {
        for (const ZeusInitItem *it = in->items; it != NULL; it = it->next) {
            scan_mut_init(sc, it->value);
        }
    }
}

static const ZeusVar *extract_local_var(const ZeusExpr *lv) {
    while (lv != NULL && lv->kind == EXPR_CAST && lv->cast.is_implicit) { lv = lv->cast.operand; }
    if (lv != NULL && lv->kind == EXPR_VAR && lv->var != NULL && lv->var->static_global == NULL) {
        return lv->var;
    }
    return NULL;
}

static void mark_lval_wide(ScSingleScan *sc, const ZeusExpr *lv) {
    const ZeusVar *v = extract_local_var(lv);
    if (v != NULL && v->id < sc->lim) {
        sc->needs_wide[v->id] = 1u;
    }
}

static void scan_mut_expr(ScSingleScan *sc, const ZeusExpr *e) {
    if (e == NULL) { return; }
    switch (e->kind) {
        case EXPR_ASSIGN: {
            const ZeusVar *lv = extract_local_var(e->assign.lhs);
            if (lv != NULL && lv->id < sc->lim) {
                if (e->assign.is_compound) {
                    sc->needs_wide[lv->id] = 1u;
                } else {
                    sc_check_assign_rhs(sc, lv->id, e->assign.rhs);
                }
            }
            scan_mut_expr(sc, e->assign.lhs);
            scan_mut_expr(sc, e->assign.rhs);
            break;
        }
        case EXPR_UNARY:
            if (e->unary.op == UN_ADDR || e->unary.op == UN_PRE_INC || e->unary.op == UN_PRE_DEC) {
                mark_lval_wide(sc, e->unary.operand);
            }
            scan_mut_expr(sc, e->unary.operand);
            break;
        case EXPR_POST_INC:
        case EXPR_POST_DEC:
            mark_lval_wide(sc, e->unary.operand);
            scan_mut_expr(sc, e->unary.operand);
            break;
        case EXPR_BINARY:
            if ((e->binary.op == BIN_ADD || e->binary.op == BIN_SUB) &&
                e->type != NULL && e->type->kind == TY_PTR) {
                if (e->binary.lhs != NULL && e->binary.lhs->type != NULL &&
                    e->binary.lhs->type->kind == TY_PTR) {
                    mark_lval_wide(sc, e->binary.lhs);
                }
                if (e->binary.rhs != NULL && e->binary.rhs->type != NULL &&
                    e->binary.rhs->type->kind == TY_PTR) {
                    mark_lval_wide(sc, e->binary.rhs);
                }
            }
            scan_mut_expr(sc, e->binary.lhs);
            scan_mut_expr(sc, e->binary.rhs);
            break;
        case EXPR_TERNARY:
            scan_mut_expr(sc, e->ternary.cond);
            scan_mut_expr(sc, e->ternary.then_expr);
            scan_mut_expr(sc, e->ternary.else_expr);
            break;
        case EXPR_CALL:
            scan_mut_expr(sc, e->call.callee);
            for (uint32_t i = 0u; i < e->call.arg_count; i++) {
                scan_mut_expr(sc, e->call.args[i]);
            }
            break;
        case EXPR_CAST:
            scan_mut_expr(sc, e->cast.operand);
            break;
        case EXPR_MEMBER:
            scan_mut_expr(sc, e->member.base);
            break;
        case EXPR_COMMA:
            scan_mut_expr(sc, e->comma.lhs);
            scan_mut_expr(sc, e->comma.rhs);
            break;
        case EXPR_COMPOUND_LIT:
            scan_mut_init(sc, e->compound_lit.init);
            break;
        case EXPR_STMT_EXPR:
            scan_mut_stmt(sc, e->stmt_expr.block);
            break;
        case EXPR_SAFEC_TAKE:
            /* _Take(v) only clears v to NULL (0), which preserves single-or-null invariant! */
            scan_mut_expr(sc, e->safec_take.lval);
            break;
        case EXPR_SAFEC_INTRINSIC:
            scan_mut_expr(sc, e->safec_intr.arg0);
            scan_mut_expr(sc, e->safec_intr.arg1);
            scan_mut_expr(sc, e->safec_intr.arg2);
            break;
        default:
            break;
    }
}

static void scan_mut_stmt(ScSingleScan *sc, const ZeusStmt *st) {
    if (st == NULL) { return; }
    switch (st->kind) {
        case STMT_BLOCK:
            for (const ZeusStmt *c = st->block.first; c != NULL; c = c->next) {
                scan_mut_stmt(sc, c);
            }
            break;
        case STMT_VAR_DECL:
            if (st->var_decl.var != NULL && st->var_decl.var->static_global == NULL &&
                st->var_decl.var->id < sc->lim && st->var_decl.init != NULL) {
                uint32_t vid = st->var_decl.var->id;
                if (st->var_decl.init->kind == INIT_EXPR) {
                    sc_check_assign_rhs(sc, vid, st->var_decl.init->expr);
                } else if (st->var_decl.init->kind == INIT_LIST &&
                           st->var_decl.init->items != NULL &&
                           st->var_decl.init->items->next == NULL &&
                           st->var_decl.init->items->value != NULL &&
                           st->var_decl.init->items->value->kind == INIT_EXPR) {
                    sc_check_assign_rhs(sc, vid, st->var_decl.init->items->value->expr);
                } else {
                    sc->needs_wide[vid] = 1u;
                }
            }
            scan_mut_init(sc, st->var_decl.init);
            break;
        case STMT_EXPR:
            scan_mut_expr(sc, st->expr);
            break;
        case STMT_RETURN:
            scan_mut_expr(sc, st->ret.value);
            break;
        case STMT_IF:
            scan_mut_expr(sc, st->if_stmt.cond);
            scan_mut_stmt(sc, st->if_stmt.then_stmt);
            scan_mut_stmt(sc, st->if_stmt.else_stmt);
            break;
        case STMT_WHILE:
        case STMT_DO_WHILE:
            scan_mut_expr(sc, st->loop.cond);
            scan_mut_stmt(sc, st->loop.body);
            break;
        case STMT_FOR:
            scan_mut_stmt(sc, st->for_stmt.init);
            scan_mut_expr(sc, st->for_stmt.cond);
            scan_mut_expr(sc, st->for_stmt.post);
            scan_mut_stmt(sc, st->for_stmt.body);
            break;
        case STMT_SWITCH:
            scan_mut_expr(sc, st->switch_stmt.cond);
            scan_mut_stmt(sc, st->switch_stmt.body);
            break;
        case STMT_CASE:
        case STMT_DEFAULT:
            scan_mut_stmt(sc, st->case_stmt.body);
            break;
        case STMT_LABEL:
            scan_mut_stmt(sc, st->label_stmt.body);
            break;
        default:
            break;
    }
}

void safec_scan_mutated_params(IrBuilder *b, const ZeusFunc *ast_fn) {
    if (b == NULL || b->local_needs_wide == NULL || ast_fn == NULL || ast_fn->body == NULL) {
        return;
    }
    uint32_t lim = b->local_count;
    const ZeusType *var_types_stk[128];
    const ZeusType **var_types = var_types_stk;
    if (lim <= 128u) {
        memset(var_types_stk, 0, sizeof(const ZeusType *) * (size_t)lim);
    } else {
        var_types = (const ZeusType **)calloc((size_t)lim, sizeof(const ZeusType *));
        if (var_types == NULL) {
            memset(b->local_needs_wide, 1, (size_t)lim);
            return;
        }
    }

    for (uint32_t i = 0u; i < ast_fn->param_count; i++) {
        const ZeusVar *pv = ast_fn->params[i];
        if (pv == NULL || pv->id >= lim) { continue; }
        var_types[pv->id] = pv->type;
        const ZeusSafeCTypeMeta *pm = pv->type != NULL ? pv->type->safec : NULL;
        if (pm == NULL && ast_fn->type != NULL && i < ast_fn->type->param_count &&
            ast_fn->type->param_types[i] != NULL) {
            pm = ast_fn->type->param_types[i]->safec;
        }
        if (!sc_type_is_plain_single_ptr(pv->type, pm, 1u)) {
            b->local_needs_wide[pv->id] = 1u;
        }
    }
    for (const ZeusVar *lv = ast_fn->locals_head; lv != NULL; lv = lv->next_local) {
        if (lv->static_global != NULL || lv->id >= lim || var_types[lv->id] != NULL) { continue; }
        var_types[lv->id] = lv->type;
        if (!sc_type_is_plain_single_ptr(lv->type, NULL, 1u)) {
            b->local_needs_wide[lv->id] = 1u;
        }
    }

    ScSingleScan sc;
    sc.needs_wide = b->local_needs_wide;
    sc.var_types = var_types;
    sc.lim = lim;
    sc.edge_cnt = 0u;

    scan_mut_stmt(&sc, ast_fn->body);

    bool prop = true;
    while (prop) {
        prop = false;
        for (uint32_t ei = 0u; ei < sc.edge_cnt; ei++) {
            if (sc.needs_wide[sc.edge_src[ei]] != 0u && sc.needs_wide[sc.edge_dst[ei]] == 0u) {
                sc.needs_wide[sc.edge_dst[ei]] = 1u;
                prop = true;
            }
        }
    }
    if (var_types != var_types_stk) {
        free(var_types);
    }
}

bool safec_var_is_wide(const IrBuilder *b, const ZeusVar *var) {
    if (!b->safec_mode || b->safec_no_bounds || var == NULL || var->static_global != NULL) {
        return false;
    }
    if (var->type == NULL || var->type->kind != TY_PTR || var->type->is_atomic) { return false; }
    if (var->type->base != NULL && var->type->base->kind == TY_FUNC) { return false; }
    if (var->is_param && var->type->base != NULL && var->type->base->kind == TY_VOID &&
        (var->type->safec == NULL ||
         var->type->safec->bounds_kind == SC_BND_DEFAULT ||
         var->type->safec->bounds_kind == SC_BND_SINGLE)) {
        return false;
    }
    if (var->type->safec != NULL) {
        uint8_t bk = var->type->safec->bounds_kind;
        if (bk == SC_BND_UNSAFE_INDEXABLE || bk == SC_BND_TERMINATED_BY) {
            return false;
        }
    }
    if (!var->is_param && var->type->safec != NULL && var->type->safec->bounds_kind == SC_BND_SINGLE) {
        return false;
    }
    /* Campaign 18 P8 (C18-R1): Any __single / default pointer parameter or local whose
     * address is never taken, never pointer-offset, and whose initializers/assignments are
     * provably single-element-or-null of >= sizeof(*var) does NOT need {lo, hi} wide slots! */
    if (b->local_needs_wide != NULL && var->id < b->local_count &&
        b->local_needs_wide[var->id] == 0u) {
        return false;
    }
    return true;
}

void safec_apply_type_bounds(IrBuilder *b, const ZeusType *ty, ScWidePtr *out, bool scan_nt) {
    if (ty == NULL || ty->kind != TY_PTR) {
        return;
    }
    if (safec_type_is_nt_ptr(ty)) {
        out->is_nt = true;
        if (scan_nt) {
            out->lo = out->ptr;
            out->hi = emit_safec_nt_scan_unbounded(b, out->ptr, true);
            out->has_bounds = true;
        }
        return;
    }
    const ZeusSafeCTypeMeta *m = ty->safec;
    uint64_t const_cnt = 0u;
    const ZeusType *cnt_ty = NULL;
    if (m != NULL && m->bounds_ref_param < 0 && m->bounds_ref_field == NULL &&
        safec_meta_eval_const_count(m, &const_cnt, &cnt_ty)) {
        out->lo = out->ptr;
        out->hi = emit_safec_hi_from_const_meta(b, out->ptr, ty, m, const_cnt, cnt_ty,
                                                m->bounds_loc);
        out->has_bounds = true;
        return;
    }
    if (ty->base != NULL && ty->base->kind != TY_VOID && ty->base->kind != TY_FUNC &&
        ty->base->size > 0u &&
        (m == NULL || m->bounds_kind == SC_BND_DEFAULT || m->bounds_kind == SC_BND_SINGLE)) {
        out->lo = out->ptr;
        out->hi = emit_safec_single_hi(b, out->ptr, ty->base->size);
        out->has_bounds = true;
    }
}

void safec_fallback_wide_bounds(IrBuilder *b, const ZeusType *ty, ScWidePtr *w) {
    if (w->has_bounds) {
        return;
    }
    if (w->is_nt || safec_type_is_nt_ptr(ty)) {
        w->lo = w->ptr;
        w->hi = emit_safec_nt_scan_unbounded(b, w->ptr, true);
        w->has_bounds = true;
        w->is_nt = true;
        return;
    }
    if (ty != NULL && ty->kind == TY_PTR && ty->safec != NULL &&
        ty->safec->bounds_ref_param < 0 && ty->safec->bounds_ref_field == NULL) {
        uint64_t const_cnt = 0u;
        const ZeusType *cnt_ty = NULL;
        if (safec_meta_eval_const_count(ty->safec, &const_cnt, &cnt_ty)) {
            w->lo = w->ptr;
            w->hi = emit_safec_hi_from_const_meta(b, w->ptr, ty, ty->safec, const_cnt, cnt_ty,
                                                  ty->safec->bounds_loc);
            w->has_bounds = true;
            return;
        }
    }
    if (ty != NULL && ty->kind == TY_PTR && ty->base != NULL &&
        ty->base->kind != TY_VOID && ty->base->kind != TY_FUNC && ty->base->size > 0u) {
        w->lo = w->ptr;
        w->hi = emit_safec_single_hi(b, w->ptr, ty->base->size);
        w->has_bounds = true;
        return;
    }
    if (ty != NULL && ty->kind == TY_PTR && ty->base != NULL && ty->base->kind == TY_VOID &&
        (ty->safec == NULL || ty->safec->bounds_kind == SC_BND_DEFAULT)) {
        /* Unannotated opaque void * with unknown size (e.g. bsearch return):
         * null -> [0, 0), non-null -> [ptr, UINTPTR_MAX], matching void * parameters. */
        ZeusIrType pi = b->target->ptr_size == 8u ? IR_I64 : IR_I32;
        uint64_t max_u = (b->target->ptr_size == 8u) ? UINT64_MAX : 0xffffffffu;
        uint32_t p_i = emit_inst(b, IR_PTRTOINT, pi, w->ptr, ZEUS_IR_NONE, ZEUS_IR_NONE);
        uint32_t is_null = emit_icmp(b, IR_CMP_EQ, p_i, emit_const_i(b, pi, 0u));
        w->lo = w->ptr;
        w->hi = emit_inst(b, IR_SELECT, IR_PTR, is_null,
                          emit_const_i(b, IR_PTR, 0u), emit_const_i(b, IR_PTR, max_u));
        w->has_bounds = true;
        return;
    }
    /* Fail closed on other unknown-width pointers: empty range [ptr, ptr) */
    w->lo = w->ptr;
    w->hi = w->ptr;
    w->has_bounds = true;
}

const ZeusSafeCTypeMeta *safec_var_type_meta(const IrBuilder *b, const ZeusVar *var) {
    if (var == NULL || var->type == NULL || var->type->kind != TY_PTR) {
        return NULL;
    }
    const ZeusSafeCTypeMeta *m = var->type->safec;
    if (var->is_param && b != NULL && b->cur_ast_func != NULL &&
        b->cur_ast_func->type != NULL &&
        var->param_idx < b->cur_ast_func->type->param_count &&
        b->cur_ast_func->type->param_types[var->param_idx] != NULL) {
        const ZeusSafeCTypeMeta *pm = b->cur_ast_func->type->param_types[var->param_idx]->safec;
        if (m == NULL || (m->bounds_kind == SC_BND_DEFAULT && pm != NULL)) {
            m = pm;
        }
    }
    return m;
}

static bool safec_expr_refs_var(const ZeusExpr *e, const ZeusVar *v, uint32_t depth) {
    if (e == NULL || v == NULL || depth > 16u) {
        return false;
    }
    switch (e->kind) {
        case EXPR_VAR:
            return e->var == v;
        case EXPR_UNARY:
            return safec_expr_refs_var(e->unary.operand, v, depth + 1u);
        case EXPR_BINARY:
            return safec_expr_refs_var(e->binary.lhs, v, depth + 1u) ||
                   safec_expr_refs_var(e->binary.rhs, v, depth + 1u);
        case EXPR_CAST:
            return safec_expr_refs_var(e->cast.operand, v, depth + 1u);
        case EXPR_TERNARY:
            return safec_expr_refs_var(e->ternary.cond, v, depth + 1u) ||
                   safec_expr_refs_var(e->ternary.then_expr, v, depth + 1u) ||
                   safec_expr_refs_var(e->ternary.else_expr, v, depth + 1u);
        case EXPR_COMMA:
            return safec_expr_refs_var(e->comma.lhs, v, depth + 1u) ||
                   safec_expr_refs_var(e->comma.rhs, v, depth + 1u);
        case EXPR_MEMBER:
            return safec_expr_refs_var(e->member.base, v, depth + 1u);
        default:
            return false;
    }
}

bool safec_is_coupled_local_assign(const IrBuilder *b, const ZeusExpr *ptr_assign,
                                   const ZeusExpr *cnt_assign) {
    if (b == NULL || !b->safec_mode || b->safec_no_bounds || b->local_lo_allocas == NULL ||
        ptr_assign == NULL || cnt_assign == NULL) {
        return false;
    }
    if (ptr_assign->kind != EXPR_ASSIGN || ptr_assign->assign.is_compound ||
        cnt_assign->kind != EXPR_ASSIGN) {
        return false;
    }
    const ZeusExpr *pl = ptr_assign->assign.lhs;
    const ZeusExpr *cl = cnt_assign->assign.lhs;
    if (pl == NULL || cl == NULL ||
        pl->kind != EXPR_VAR || pl->var == NULL || pl->var->static_global != NULL ||
        pl->type == NULL || pl->type->is_atomic ||
        pl->var->id >= b->local_count || b->local_lo_allocas[pl->var->id] == ZEUS_IR_NONE ||
        cl->kind != EXPR_VAR || cl->var == NULL || cl->var->static_global != NULL) {
        return false;
    }
    const ZeusSafeCTypeMeta *m = safec_var_type_meta(b, pl->var);
    if (m == NULL || (!safec_is_counted_or_sized(m->bounds_kind) &&
                      m->bounds_kind != SC_BND_ENDED_BY)) {
        return false;
    }
    if (pl->var->is_param && m->bounds_ref_param >= 0 && b->cur_ast_func != NULL &&
        (uint32_t)m->bounds_ref_param < b->cur_ast_func->param_count &&
        b->cur_ast_func->params[(uint32_t)m->bounds_ref_param] == cl->var) {
        return true;
    }
    return safec_expr_refs_var(m->bounds_expr, cl->var, 0u);
}

void safec_narrow_var_bounds(IrBuilder *b, const ZeusVar *var, ScWidePtr *w,
                             const ZeusType *rhs_ty, ZeusSourceLoc loc) {
    if (b == NULL || var == NULL || w == NULL) {
        return;
    }
    const ZeusSafeCTypeMeta *m = safec_var_type_meta(b, var);
    bool has_counted_or_sized = (m != NULL && safec_is_counted_or_sized(m->bounds_kind));
    bool has_ended_by = (m != NULL && m->bounds_kind == SC_BND_ENDED_BY);
    if (!has_counted_or_sized && !has_ended_by) {
        if (!w->has_bounds) {
            safec_fallback_wide_bounds(b, var->type, w);
        }
        return;
    }

    ZeusIrType pi = b->target->ptr_size == 8u ? IR_I64 : IR_I32;
    bool or_null = (m->bounds_kind == SC_BND_COUNTED_BY_OR_NULL ||
                    m->bounds_kind == SC_BND_SIZED_BY_OR_NULL ||
                    m->nullability == SC_NULL_NULLABLE);

    uint32_t decl_hi = ZEUS_IR_NONE;
    if (has_counted_or_sized) {
        uint32_t cnt_val = ZEUS_IR_NONE;
        const ZeusType *cnt_ty = NULL;
        if (var->is_param && m->bounds_ref_param >= 0 && b->cur_ast_func != NULL &&
            (uint32_t)m->bounds_ref_param < b->cur_ast_func->param_count) {
            const ZeusVar *cvar = b->cur_ast_func->params[(uint32_t)m->bounds_ref_param];
            cnt_val = emit_inst(b, IR_LOAD, ast_type_to_ir(cvar->type),
                                b->local_allocas[cvar->id], ZEUS_IR_NONE, ZEUS_IR_NONE);
            cnt_ty = cvar->type;
        } else if (m->bounds_expr != NULL) {
            cnt_val = lower_expr(b, m->bounds_expr);
            cnt_ty = m->bounds_expr->type;
        }
        if (cnt_val != ZEUS_IR_NONE) {
            uint64_t esz = (m->bounds_kind == SC_BND_SIZED_BY ||
                            m->bounds_kind == SC_BND_SIZED_BY_OR_NULL)
                               ? 1u
                               : (var->type->base != NULL && var->type->base->size > 0u
                                      ? var->type->base->size : 1u);
            decl_hi = emit_safec_hi_from_count(b, w->ptr, cnt_val, cnt_ty, esz, or_null, loc);
        }
    } else if (has_ended_by) {
        if (var->is_param && m->bounds_ref_param >= 0 && b->cur_ast_func != NULL &&
            (uint32_t)m->bounds_ref_param < b->cur_ast_func->param_count) {
            const ZeusVar *evar = b->cur_ast_func->params[(uint32_t)m->bounds_ref_param];
            decl_hi = emit_inst(b, IR_LOAD, IR_PTR, b->local_allocas[evar->id],
                                ZEUS_IR_NONE, ZEUS_IR_NONE);
        } else if (m->bounds_expr != NULL) {
            uint32_t ev = lower_expr(b, m->bounds_expr);
            ZeusIrType e_ir = b->fn->insts[ev].type;
            if (e_ir == IR_PTR) {
                decl_hi = ev;
            } else if (zeus_ir_type_is_int(e_ir)) {
                uint32_t ev_pi = ev;
                if (e_ir != pi) {
                    uint32_t eb = zeus_ir_type_bits(e_ir, b->target);
                    uint32_t pb = zeus_ir_type_bits(pi, b->target);
                    if (eb < pb) {
                        ev_pi = emit_inst(b, IR_ZEXT, pi, ev, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    } else if (eb > pb) {
                        ev_pi = emit_inst(b, IR_TRUNC, pi, ev, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    }
                }
                decl_hi = emit_inst(b, IR_INTTOPTR, IR_PTR, ev_pi, ZEUS_IR_NONE, ZEUS_IR_NONE);
            }
        }
    }

    if (decl_hi == ZEUS_IR_NONE) {
        if (!w->has_bounds) {
            safec_fallback_wide_bounds(b, var->type, w);
        }
        return;
    }

    uint32_t p_i = emit_inst(b, IR_PTRTOINT, pi, w->ptr, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t zero_i = emit_const_i(b, pi, 0u);
    uint32_t is_null = emit_icmp(b, IR_CMP_EQ, p_i, zero_i);

    if (b->safec_in_unsafe_stmt) {
        if (w->has_bounds) {
            safec_mark_ir_unsafe_used(b);
        }
        uint32_t new_lo = w->ptr;
        uint32_t new_hi = decl_hi;
        if (or_null) {
            uint32_t null_p = emit_const_i(b, IR_PTR, 0u);
            new_lo = emit_inst(b, IR_SELECT, IR_PTR, is_null, null_p, new_lo);
            new_hi = emit_inst(b, IR_SELECT, IR_PTR, is_null, null_p, new_hi);
        }
        w->lo = new_lo;
        w->hi = new_hi;
        w->has_bounds = true;
        return;
    }

    if (!w->has_bounds) {
        safec_fallback_wide_bounds(b, rhs_ty != NULL ? rhs_ty : var->type, w);
    }

    uint32_t rlo_i = emit_inst(b, IR_PTRTOINT, pi, w->lo, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t rhi_i = emit_inst(b, IR_PTRTOINT, pi, w->hi, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t dhi_i = emit_inst(b, IR_PTRTOINT, pi, decl_hi, ZEUS_IR_NONE, ZEUS_IR_NONE);

    uint32_t bad_lo = emit_icmp(b, IR_CMP_ULT, p_i, rlo_i);
    uint32_t bad_hi = emit_icmp(b, IR_CMP_UGT, dhi_i, rhi_i);
    uint32_t bad_ord = emit_icmp(b, IR_CMP_ULT, dhi_i, p_i);
    uint32_t bad1 = emit_inst(b, IR_OR, IR_I32, bad_lo, bad_hi, ZEUS_IR_NONE);
    uint32_t bad = emit_inst(b, IR_OR, IR_I32, bad1, bad_ord, ZEUS_IR_NONE);
    if (or_null) {
        uint32_t not_null = emit_icmp(b, IR_CMP_NE, p_i, zero_i);
        bad = emit_inst(b, IR_AND, IR_I32, bad, not_null, ZEUS_IR_NONE);
    }
    emit_safec_trap_if(b, bad, "declared bounds exceed source buffer bounds", loc);

    /* Clamp [new_lo, new_hi) to [max(rhs_lo, ptr), min(rhs_hi, decl_hi)) */
    uint32_t p_gt_rlo = emit_icmp(b, IR_CMP_UGT, p_i, rlo_i);
    uint32_t new_lo = emit_inst(b, IR_SELECT, IR_PTR, p_gt_rlo, w->ptr, w->lo);
    uint32_t dhi_lt_rhi = emit_icmp(b, IR_CMP_ULT, dhi_i, rhi_i);
    uint32_t new_hi = emit_inst(b, IR_SELECT, IR_PTR, dhi_lt_rhi, decl_hi, w->hi);
    if (or_null) {
        uint32_t null_p = emit_const_i(b, IR_PTR, 0u);
        new_lo = emit_inst(b, IR_SELECT, IR_PTR, is_null, null_p, new_lo);
        new_hi = emit_inst(b, IR_SELECT, IR_PTR, is_null, null_p, new_hi);
    }
    w->lo = new_lo;
    w->hi = new_hi;
    w->has_bounds = true;
}

void safec_compute_member_bounds(IrBuilder *b, const ZeusExpr *mem_expr,
                                        uint32_t st_base, uint32_t pv, ScWidePtr *out) {
    out->ptr = pv;
    out->lo = pv;
    const ZeusSafeCTypeMeta *fm = mem_expr->type->safec;
    if (fm != NULL && fm->bounds_ref_field != NULL) {
        const ZeusField *cf = fm->bounds_ref_field;
        uint32_t cf_addr = emit_ptr_offset(b, st_base, cf->offset);
        if (fm->bounds_kind == SC_BND_ENDED_BY) {
            out->hi = emit_inst(b, IR_LOAD, IR_PTR, cf_addr, ZEUS_IR_NONE, ZEUS_IR_NONE);
            out->has_bounds = true;
            return;
        }
        if (safec_is_counted_or_sized(fm->bounds_kind)) {
            bool cf_vol = (cf->type != NULL && cf->type->is_volatile) ||
                          (mem_expr->type != NULL && mem_expr->type->is_volatile);
            uint32_t cf_val = cf->is_bitfield
                                  ? emit_bitfield_load(b, cf_addr, cf, cf_vol)
                                  : emit_inst(b, IR_LOAD, ast_type_to_ir(cf->type),
                                              cf_addr, ZEUS_IR_NONE, ZEUS_IR_NONE);
            uint64_t esz = (fm->bounds_kind == SC_BND_SIZED_BY || fm->bounds_kind == SC_BND_SIZED_BY_OR_NULL)
                               ? 1u
                               : (mem_expr->type->base != NULL && mem_expr->type->base->size > 0u
                                      ? mem_expr->type->base->size : 1u);
            bool or_null = (fm->bounds_kind == SC_BND_COUNTED_BY_OR_NULL ||
                            fm->bounds_kind == SC_BND_SIZED_BY_OR_NULL ||
                            fm->nullability == SC_NULL_NULLABLE);
            out->hi = emit_safec_hi_from_count(b, pv, cf_val, cf->type, esz, or_null, mem_expr->loc);
            out->has_bounds = true;
            return;
        }
    }
    if (fm != NULL && fm->bounds_ref_field == NULL) {
        uint64_t const_cnt = 0u;
        const ZeusType *cnt_ty = NULL;
        if (safec_meta_eval_const_count(fm, &const_cnt, &cnt_ty)) {
            out->hi = emit_safec_hi_from_const_meta(b, pv, mem_expr->type, fm, const_cnt, cnt_ty,
                                                    mem_expr->loc);
            out->has_bounds = true;
            return;
        }
    }
    if (safec_type_is_nt_ptr(mem_expr->type)) {
        out->is_nt = true;
        return;
    }
    if (mem_expr->type->base != NULL && mem_expr->type->base->kind != TY_VOID &&
        mem_expr->type->base->kind != TY_FUNC && mem_expr->type->base->size > 0u &&
        (fm == NULL || fm->bounds_kind == SC_BND_DEFAULT || fm->bounds_kind == SC_BND_SINGLE)) {
        out->hi = emit_safec_single_hi(b, pv, mem_expr->type->base->size);
        out->has_bounds = true;
    }
}

/* Campaign 14: True when ptr_expr is a direct __single / default pointer (not wide-tracked,
 * not array-decayed, not pointer arithmetic, not counted/sized/ended/terminated) whose base
 * object covers deref_ty. Allows eliding redundant 17-op null+wrap+bounds checks on _Nonnull __single! */
static bool expr_is_direct_single_ptr(const IrBuilder *b, const ZeusExpr *e,
                                      const ZeusType *deref_ty) {
    if (e == NULL || e->type == NULL || e->type->kind != TY_PTR || e->type->base == NULL) {
        return false;
    }
    if (e->type->base->kind == TY_VOID || e->type->base->kind == TY_FUNC ||
        e->type->base->size == 0u) {
        return false;
    }
    if (deref_ty == NULL || deref_ty->size == 0u || deref_ty->size > e->type->base->size) {
        return false;
    }
    const ZeusSafeCTypeMeta *m = e->type->safec;
    if (m != NULL && m->bounds_kind != SC_BND_DEFAULT && m->bounds_kind != SC_BND_SINGLE) {
        return false;
    }
    if (safec_type_is_nt_ptr(e->type)) { return false; }

    if (e->kind == EXPR_VAR && e->var != NULL) {
        if (e->var->static_global != NULL) { return true; }
        if (e->var->id < b->local_count && !safec_var_is_wide(b, e->var)) { return true; }
        return false;
    }
    if (e->kind == EXPR_GLOBAL) { return true; }
    if (e->kind == EXPR_MEMBER) { return true; }
    if (e->kind == EXPR_UNARY && e->unary.op == UN_ADDR) {
        const ZeusExpr *op = e->unary.operand;
        if (op == NULL || op->type == NULL) { return false; }
        if (op->type->kind == TY_ARRAY && op->type->is_incomplete) { return false; }
        if (!e->unary.is_decay && op->kind == EXPR_UNARY && op->unary.op == UN_DEREF) {
            return false;
        }
        return true;
    }
    return false;
}

uint32_t lower_deref_ptr_checked(IrBuilder *b, const ZeusExpr *ptr_expr,
                                        const ZeusType *deref_ty, uint8_t flags,
                                        ZeusSourceLoc loc) {
    bool was_addr_of = b->in_addr_of;
    b->in_addr_of = false;
    uint32_t ptr_val = ZEUS_IR_NONE;
    if (!b->safec_mode || b->safec_no_bounds || b->safec_in_unsafe_stmt ||
        (flags & (SC_EXPR_BOUNDS_PROVEN | SC_EXPR_IN_UNSAFE | SC_EXPR_NO_BOUNDS_CHECKS)) != 0u) {
        if (b->safec_mode && !b->safec_no_bounds &&
            (b->safec_in_unsafe_stmt || (flags & SC_EXPR_IN_UNSAFE) != 0u) &&
            (flags & (SC_EXPR_BOUNDS_PROVEN | SC_EXPR_NO_BOUNDS_CHECKS)) == 0u) {
            safec_mark_ir_unsafe_used(b);
        }
        ptr_val = lower_expr(b, ptr_expr);
    } else if (expr_is_direct_single_ptr(b, ptr_expr, deref_ty)) {
        ptr_val = lower_expr(b, ptr_expr);
        bool is_addr = (ptr_expr->kind == EXPR_UNARY && ptr_expr->unary.op == UN_ADDR);
        if (!is_addr && (safec_type_is_nullable(ptr_expr->type) ||
                         (flags & SC_EXPR_NEEDS_NULL_TRAP) != 0u)) {
            emit_safec_null_check(b, ptr_val, loc);
        }
    } else {
        ScWidePtr w;
        lower_wide_ptr(b, ptr_expr, &w);
        uint64_t esz = (deref_ty != NULL && deref_ty->size > 0u) ? deref_ty->size : 1u;
        if (w.has_bounds) {
            emit_safec_bounds_check(b, w.ptr, w.lo, w.hi, esz, loc);
        } else {
            emit_safec_null_check(b, w.ptr, loc);
        }
        ptr_val = w.ptr;
    }
    b->in_addr_of = was_addr_of;

    if (!was_addr_of && (b->ubsan_flags & ZEUS_UBSAN_ENABLE) != 0u &&
        deref_ty != NULL && deref_ty->kind != TY_FUNC && deref_ty->kind != TY_VOID) {
        if ((b->ubsan_flags & ZEUS_UBSAN_NULL_DEREF) != 0u) {
            uint32_t is_null = emit_icmp(b, IR_CMP_EQ, ptr_val, emit_const_i(b, IR_PTR, 0u));
            emit_ubsan_trap_if(b, is_null, loc, "null pointer dereference");
        }
        if ((b->ubsan_flags & ZEUS_UBSAN_ALIGN) != 0u &&
            deref_ty->align > 1u && !deref_ty->is_packed) {
            ZeusIrType pi = b->target->ptr_size == 8u ? IR_I64 : IR_I32;
            uint32_t p_i = emit_inst(b, IR_PTRTOINT, pi, ptr_val, ZEUS_IR_NONE, ZEUS_IR_NONE);
            uint32_t mask = emit_const_i(b, pi, (uint64_t)(deref_ty->align - 1u));
            uint32_t rem = emit_inst(b, IR_AND, pi, p_i, mask, ZEUS_IR_NONE);
            uint32_t mis = emit_icmp(b, IR_CMP_NE, rem, emit_const_i(b, pi, 0u));
            emit_ubsan_trap_if(b, mis, loc, "misaligned pointer dereference");
        }
    }
    return ptr_val;
}

void lower_wide_ptr(IrBuilder *b, const ZeusExpr *e, ScWidePtr *out) {
    memset(out, 0, sizeof(*out));
    out->ptr = ZEUS_IR_NONE;
    out->lo = ZEUS_IR_NONE;
    out->hi = ZEUS_IR_NONE;
    if (e == NULL) {
        out->ptr = emit_const_i(b, IR_PTR, 0u);
        return;
    }

    /* Null pointer integer constant 0 -> {0, 0, 0} */
    if (e->kind == EXPR_INT_LIT && e->int_val == 0u) {
        uint32_t z = emit_const_i(b, IR_PTR, 0u);
        out->ptr = z;
        out->lo = z;
        out->hi = z;
        out->has_bounds = true;
        return;
    }

    /* String literal: [ptr, ptr + len + 1) */
    if (e->kind == EXPR_STR_LIT) {
        out->ptr = lower_expr(b, e);
        uint64_t elem_sz = (e->type != NULL && e->type->base != NULL && e->type->base->size > 0u)
                               ? e->type->base->size : 1u;
        uint64_t total = (uint64_t)e->str_val.len + elem_sz;
        out->lo = out->ptr;
        out->hi = emit_ptr_offset(b, out->ptr, total);
        out->has_bounds = true;
        out->is_nt = true;
        return;
    }

    /* Comma expression: evaluate lhs for side effects, preserve wide bounds of rhs */
    if (e->kind == EXPR_COMMA) {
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
            lower_wide_ptr(b, e->comma.rhs, out);
            safec_narrow_var_bounds(b, pvar, &w, pa->assign.rhs->type, pa->loc);
            (void)emit_inst(b, IR_STORE, IR_VOID, b->local_lo_allocas[pid], w.lo, ZEUS_IR_NONE);
            (void)emit_inst(b, IR_STORE, IR_VOID, b->local_hi_allocas[pid], w.hi, ZEUS_IR_NONE);
            return;
        }
        (void)lower_expr(b, e->comma.lhs);
        lower_wide_ptr(b, e->comma.rhs, out);
        return;
    }

    /* Ternary pointer expression: cond ? then_expr : else_expr preserves per-branch wide bounds */
    if (e->kind == EXPR_TERNARY && e->type != NULL && e->type->kind == TY_PTR) {
        uint32_t psz = b->target->ptr_size;
        uint32_t ptr_slot = emit_alloca_entry(b, psz, psz);
        uint32_t then_bb = ir_new_block(b->fn);
        uint32_t else_bb = ir_new_block(b->fn);
        uint32_t merge_bb = ir_new_block(b->fn);

        uint32_t cv = lower_expr(b, e->ternary.cond);
        uint32_t cc = emit_bool_cond_typed(b, cv, e->ternary.cond->type);
        (void)emit_inst(b, IR_BR, IR_VOID, cc, then_bb, else_bb);

        b->cur_bb = then_bb;
        ScWidePtr tw;
        lower_wide_ptr(b, e->ternary.then_expr, &tw);
        uint32_t then_end_bb = b->cur_bb;

        b->cur_bb = else_bb;
        ScWidePtr fw;
        lower_wide_ptr(b, e->ternary.else_expr, &fw);
        uint32_t else_end_bb = b->cur_bb;

        if (tw.has_bounds || fw.has_bounds) {
            uint32_t lo_slot = emit_alloca_entry(b, psz, psz);
            uint32_t hi_slot = emit_alloca_entry(b, psz, psz);

            b->cur_bb = then_end_bb;
            if (!tw.has_bounds) {
                safec_fallback_wide_bounds(b, e->type, &tw);
            }
            (void)emit_inst(b, IR_STORE, IR_VOID, ptr_slot, tw.ptr, ZEUS_IR_NONE);
            (void)emit_inst(b, IR_STORE, IR_VOID, lo_slot, tw.lo, ZEUS_IR_NONE);
            (void)emit_inst(b, IR_STORE, IR_VOID, hi_slot, tw.hi, ZEUS_IR_NONE);
            (void)emit_inst(b, IR_JMP, IR_VOID, merge_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);

            b->cur_bb = else_end_bb;
            if (!fw.has_bounds) {
                safec_fallback_wide_bounds(b, e->type, &fw);
            }
            (void)emit_inst(b, IR_STORE, IR_VOID, ptr_slot, fw.ptr, ZEUS_IR_NONE);
            (void)emit_inst(b, IR_STORE, IR_VOID, lo_slot, fw.lo, ZEUS_IR_NONE);
            (void)emit_inst(b, IR_STORE, IR_VOID, hi_slot, fw.hi, ZEUS_IR_NONE);
            (void)emit_inst(b, IR_JMP, IR_VOID, merge_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);

            b->cur_bb = merge_bb;
            out->ptr = emit_inst(b, IR_LOAD, IR_PTR, ptr_slot, ZEUS_IR_NONE, ZEUS_IR_NONE);
            out->lo = emit_inst(b, IR_LOAD, IR_PTR, lo_slot, ZEUS_IR_NONE, ZEUS_IR_NONE);
            out->hi = emit_inst(b, IR_LOAD, IR_PTR, hi_slot, ZEUS_IR_NONE, ZEUS_IR_NONE);
            out->has_bounds = true;
            out->is_nt = tw.is_nt && fw.is_nt;
        } else {
            b->cur_bb = then_end_bb;
            (void)emit_inst(b, IR_STORE, IR_VOID, ptr_slot, tw.ptr, ZEUS_IR_NONE);
            (void)emit_inst(b, IR_JMP, IR_VOID, merge_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);

            b->cur_bb = else_end_bb;
            (void)emit_inst(b, IR_STORE, IR_VOID, ptr_slot, fw.ptr, ZEUS_IR_NONE);
            (void)emit_inst(b, IR_JMP, IR_VOID, merge_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);

            b->cur_bb = merge_bb;
            out->ptr = emit_inst(b, IR_LOAD, IR_PTR, ptr_slot, ZEUS_IR_NONE, ZEUS_IR_NONE);
            out->has_bounds = false;
            out->is_nt = tw.is_nt && fw.is_nt;
        }
        return;
    }

    /* Address-of or array decay: UN_ADDR(op) */
    if (e->kind == EXPR_UNARY && e->unary.op == UN_ADDR) {
        const ZeusExpr *op = e->unary.operand;
        if (op->kind == EXPR_STR_LIT) {
            lower_wide_ptr(b, op, out);
            return;
        }
        /* &p[i] -> UN_ADDR(UN_DEREF(x)): preserve wide bounds of x without deref trap!
         * Note: implicit array decay of a multi-dimensional subscript (e.g. a[i] decaying
         * from T[N] to T*) has is_decay == true and MUST check the outer subscript and
         * narrow wide bounds to the inner subarray [addr, addr + sizeof(T[N])). */
        if (!e->unary.is_decay && op->kind == EXPR_UNARY && op->unary.op == UN_DEREF) {
            lower_wide_ptr(b, op->unary.operand, out);
            return;
        }
        /* Flexible array member decay: s->fam or s.fam */
        if (op->kind == EXPR_MEMBER && op->type != NULL && op->type->kind == TY_ARRAY &&
            op->type->is_incomplete && op->member.field != NULL) {
            uint32_t st_base = op->member.is_arrow
                                   ? lower_deref_ptr_checked(b, op->member.base,
                                                             op->member.base->type->base,
                                                             op->safec_flags, op->loc)
                                   : lower_lvalue_addr(b, op->member.base);
            uint32_t fam_addr = emit_ptr_offset(b, st_base, op->member.total_offset);
            out->ptr = fam_addr;
            out->lo = fam_addr;
            const ZeusSafeCTypeMeta *fm = op->member.field->type->safec;
            if (fm != NULL && fm->bounds_ref_field != NULL &&
                (fm->bounds_kind == SC_BND_COUNTED_BY || fm->bounds_kind == SC_BND_SIZED_BY)) {
                const ZeusField *cf = fm->bounds_ref_field;
                uint32_t cf_addr = emit_ptr_offset(b, st_base, cf->offset);
                bool cf_vol = (cf->type != NULL && cf->type->is_volatile) ||
                              (op->type != NULL && op->type->is_volatile);
                uint32_t cf_val = cf->is_bitfield
                                      ? emit_bitfield_load(b, cf_addr, cf, cf_vol)
                                      : emit_inst(b, IR_LOAD, ast_type_to_ir(cf->type),
                                                  cf_addr, ZEUS_IR_NONE, ZEUS_IR_NONE);
                uint64_t esz = (fm->bounds_kind == SC_BND_SIZED_BY)
                                   ? 1u
                                   : (op->type->base != NULL && op->type->base->size > 0u
                                          ? op->type->base->size : 1u);
                out->hi = emit_safec_hi_from_count(b, fam_addr, cf_val, cf->type, esz, false, op->loc);
                out->has_bounds = true;
            } else if (fm != NULL && fm->bounds_ref_field == NULL &&
                       (fm->bounds_kind == SC_BND_COUNTED_BY || fm->bounds_kind == SC_BND_SIZED_BY)) {
                uint64_t const_cnt = 0u;
                const ZeusType *cnt_ty = NULL;
                if (safec_meta_eval_const_count(fm, &const_cnt, &cnt_ty)) {
                    out->hi = emit_safec_hi_from_const_meta(b, fam_addr, op->type, fm,
                                                            const_cnt, cnt_ty, op->loc);
                    out->has_bounds = true;
                }
            }
            return;
        }
        uint32_t addr = lower_lvalue_addr(b, op);
        out->ptr = addr;
        if (op->type != NULL && op->type->size > 0u) {
            out->lo = addr;
            out->hi = emit_ptr_offset(b, addr, op->type->size);
            out->has_bounds = true;
        }
        return;
    }

    /* Pointer loaded via dereference (e.g. *pp or arr[i]): check outer deref, derive inner bounds */
    if (e->kind == EXPR_UNARY && e->unary.op == UN_DEREF &&
        e->type != NULL && e->type->kind == TY_PTR) {
        uint32_t pv = lower_expr(b, e);
        if ((e->safec_flags & SC_EXPR_NEEDS_NULL_TRAP) != 0u && !b->safec_no_bounds) {
            if (b->safec_in_unsafe_stmt) {
                safec_mark_ir_unsafe_used(b);
            } else {
                emit_safec_null_check(b, pv, e->loc);
            }
        }
        out->ptr = pv;
        safec_apply_type_bounds(b, e->type, out, true);
        return;
    }

    /* Pre/post increment or decrement on a wide local pointer preserves {lo, hi} */
    if (((e->kind == EXPR_UNARY && (e->unary.op == UN_PRE_INC || e->unary.op == UN_PRE_DEC)) ||
         e->kind == EXPR_POST_INC || e->kind == EXPR_POST_DEC) &&
        e->type != NULL && e->type->kind == TY_PTR &&
        e->unary.operand != NULL && e->unary.operand->kind == EXPR_VAR &&
        e->unary.operand->var != NULL && e->unary.operand->var->static_global == NULL &&
        b->local_lo_allocas != NULL && e->unary.operand->var->id < b->local_count &&
        b->local_lo_allocas[e->unary.operand->var->id] != ZEUS_IR_NONE) {
        uint32_t id = e->unary.operand->var->id;
        out->ptr = lower_expr(b, e);
        out->lo = emit_inst(b, IR_LOAD, IR_PTR, b->local_lo_allocas[id], ZEUS_IR_NONE, ZEUS_IR_NONE);
        out->hi = emit_inst(b, IR_LOAD, IR_PTR, b->local_hi_allocas[id], ZEUS_IR_NONE, ZEUS_IR_NONE);
        out->has_bounds = true;
        out->is_nt = safec_type_is_nt_ptr(e->type);
        return;
    }

    /* Assignment expression yielding a wide local pointer preserves {lo, hi} */
    if (e->kind == EXPR_ASSIGN && e->type != NULL && e->type->kind == TY_PTR &&
        e->assign.lhs != NULL && e->assign.lhs->kind == EXPR_VAR &&
        e->assign.lhs->var != NULL && e->assign.lhs->var->static_global == NULL &&
        !e->assign.lhs->type->is_atomic &&
        b->local_lo_allocas != NULL && e->assign.lhs->var->id < b->local_count &&
        b->local_lo_allocas[e->assign.lhs->var->id] != ZEUS_IR_NONE) {
        uint32_t id = e->assign.lhs->var->id;
        out->ptr = lower_expr(b, e);
        out->lo = emit_inst(b, IR_LOAD, IR_PTR, b->local_lo_allocas[id], ZEUS_IR_NONE, ZEUS_IR_NONE);
        out->hi = emit_inst(b, IR_LOAD, IR_PTR, b->local_hi_allocas[id], ZEUS_IR_NONE, ZEUS_IR_NONE);
        out->has_bounds = true;
        out->is_nt = safec_type_is_nt_ptr(e->type);
        return;
    }

    /* Local variable, parameter, or static local pointer */
    if (e->kind == EXPR_VAR && e->var != NULL &&
        e->type != NULL && e->type->kind == TY_PTR) {
        out->ptr = lower_expr(b, e);
        if (e->var->static_global != NULL) {
            safec_apply_type_bounds(b, e->type, out, true);
            return;
        }
        uint32_t id = e->var->id;
        if (b->local_lo_allocas != NULL && id < b->local_count &&
            b->local_lo_allocas[id] != ZEUS_IR_NONE) {
            out->lo = emit_inst(b, IR_LOAD, IR_PTR, b->local_lo_allocas[id], ZEUS_IR_NONE, ZEUS_IR_NONE);
            out->hi = emit_inst(b, IR_LOAD, IR_PTR, b->local_hi_allocas[id], ZEUS_IR_NONE, ZEUS_IR_NONE);
            out->has_bounds = true;
            out->is_nt = safec_type_is_nt_ptr(e->type);
        } else if (!safec_type_is_nt_ptr(e->type) &&
                   e->type->base != NULL && e->type->base->kind != TY_VOID &&
                   e->type->base->kind != TY_FUNC &&
                   (e->type->safec == NULL ||
                    e->type->safec->bounds_kind == SC_BND_DEFAULT ||
                    e->type->safec->bounds_kind == SC_BND_SINGLE)) {
            uint64_t esz = e->type->base->size > 0u ? e->type->base->size : 1u;
            out->lo = out->ptr;
            out->hi = emit_safec_single_hi(b, out->ptr, esz);
            out->has_bounds = true;
        } else {
            out->is_nt = safec_type_is_nt_ptr(e->type);
        }
        return;
    }

    /* Global pointer variable */
    if (e->kind == EXPR_GLOBAL && e->type != NULL && e->type->kind == TY_PTR) {
        out->ptr = lower_expr(b, e);
        safec_apply_type_bounds(b, e->type, out, true);
        return;
    }

    /* Struct member pointer with __counted_by / __sized_by / __ended_by / __single */
    if (e->kind == EXPR_MEMBER && e->type != NULL && e->type->kind == TY_PTR &&
        e->member.field != NULL) {
        uint32_t st_base = e->member.is_arrow
                               ? lower_deref_ptr_checked(b, e->member.base,
                                                         e->member.base->type->base,
                                                         e->safec_flags, e->loc)
                               : lower_lvalue_addr(b, e->member.base);
        uint32_t f_addr = emit_ptr_offset(b, st_base, e->member.total_offset);
        uint32_t pv = emit_inst(b, IR_LOAD, IR_PTR, f_addr, ZEUS_IR_NONE, ZEUS_IR_NONE);
        if ((e->safec_flags & SC_EXPR_NEEDS_NULL_TRAP) != 0u && !b->safec_no_bounds) {
            if (b->safec_in_unsafe_stmt) {
                safec_mark_ir_unsafe_used(b);
            } else {
                emit_safec_null_check(b, pv, e->loc);
            }
        }
        safec_compute_member_bounds(b, e, st_base, pv, out);
        return;
    }

    /* Pointer arithmetic: p + k or p - k preserves {lo, hi} */
    if (e->kind == EXPR_BINARY && (e->binary.op == BIN_ADD || e->binary.op == BIN_SUB) &&
        e->type != NULL && e->type->kind == TY_PTR) {
        if (e->binary.lhs->type != NULL && e->binary.lhs->type->kind == TY_PTR) {
            lower_wide_ptr(b, e->binary.lhs, out);
            uint32_t rhs = lower_expr(b, e->binary.rhs);
            out->ptr = lower_binop_value(b, e->binary.op, e->type, out->ptr, rhs);
            return;
        }
        if (e->binary.op == BIN_ADD && e->binary.rhs->type != NULL && e->binary.rhs->type->kind == TY_PTR) {
            uint32_t lhs = lower_expr(b, e->binary.lhs);
            lower_wide_ptr(b, e->binary.rhs, out);
            out->ptr = lower_binop_value(b, BIN_ADD, e->type, out->ptr, lhs);
            return;
        }
    }

    /* Cast between pointer types preserves {lo, hi} (unless casting integer 0 -> NULL) */
    if (e->kind == EXPR_CAST && e->type != NULL && e->type->kind == TY_PTR) {
        if (e->cast.operand->type != NULL && e->cast.operand->type->kind == TY_PTR) {
            lower_wide_ptr(b, e->cast.operand, out);
            if (!safec_type_is_nt_ptr(e->type)) {
                out->is_nt = false;
            }
            return;
        }
        out->ptr = lower_expr(b, e);
        /* Integer literal 0 -> NULL wide ptr {0, 0, 0} */
        if (e->cast.operand->kind == EXPR_INT_LIT && e->cast.operand->int_val == 0u) {
            out->lo = out->ptr;
            out->hi = out->ptr;
            out->has_bounds = true;
        }
        return;
    }

    /* Safe C bounds intrinsics */
    if (e->kind == EXPR_SAFEC_INTRINSIC) {
        uint8_t ik = e->safec_intr.intr_kind;
        if (ik == SC_INTR_FORGE_SINGLE) {
            out->ptr = lower_expr(b, e->safec_intr.arg0);
            uint64_t esz = (e->type != NULL && e->type->base != NULL && e->type->base->size > 0u)
                               ? e->type->base->size : 1u;
            out->lo = out->ptr;
            out->hi = emit_safec_single_hi(b, out->ptr, esz);
            out->has_bounds = true;
            return;
        }
        if (ik == SC_INTR_FORGE_BIDI && e->safec_intr.arg1 != NULL) {
            out->ptr = lower_expr(b, e->safec_intr.arg0);
            uint32_t szv = lower_expr(b, e->safec_intr.arg1);
            out->lo = out->ptr;
            out->hi = emit_safec_hi_from_count(b, out->ptr, szv, e->safec_intr.arg1->type,
                                               1u, true, e->loc);
            out->has_bounds = true;
            return;
        }
        if (ik == SC_INTR_NT_TO_INDEXABLE || ik == SC_INTR_UNSAFE_NT_TO_INDEXABLE) {
            ScWidePtr src_w;
            lower_wide_ptr(b, e->safec_intr.arg0, &src_w);
            out->ptr = src_w.ptr;
            out->lo = src_w.ptr;
            if (src_w.has_bounds) {
                out->hi = emit_safec_nt_scan(b, &src_w, e->loc);
                out->has_bounds = true;
            } else if (src_w.is_nt || safec_type_is_nt_ptr(e->safec_intr.arg0->type)) {
                out->hi = emit_safec_nt_scan_unbounded(b, src_w.ptr, false);
                out->has_bounds = true;
            }
            return;
        }
        out->ptr = lower_expr(b, e);
        return;
    }

    /* _Take(lv): preserve wide bounds of lv and clear lv's pointer & lo/hi slots */
    if (e->kind == EXPR_SAFEC_TAKE) {
        const ZeusExpr *lv = e->safec_take.lval;
        if (lv->kind == EXPR_VAR && lv->var != NULL && lv->var->static_global == NULL &&
            b->local_lo_allocas != NULL && lv->var->id < b->local_count &&
            b->local_lo_allocas[lv->var->id] != ZEUS_IR_NONE) {
            uint32_t id = lv->var->id;
            uint32_t addr = b->local_allocas[id];
            out->ptr = emit_inst(b, IR_LOAD, IR_PTR, addr, ZEUS_IR_NONE, ZEUS_IR_NONE);
            out->lo = emit_inst(b, IR_LOAD, IR_PTR, b->local_lo_allocas[id], ZEUS_IR_NONE, ZEUS_IR_NONE);
            out->hi = emit_inst(b, IR_LOAD, IR_PTR, b->local_hi_allocas[id], ZEUS_IR_NONE, ZEUS_IR_NONE);
            out->has_bounds = true;
            out->is_nt = safec_type_is_nt_ptr(lv->type);
            uint32_t z = emit_const_i(b, IR_PTR, 0u);
            (void)emit_inst(b, IR_STORE, IR_VOID, addr, z, ZEUS_IR_NONE);
            (void)emit_inst(b, IR_STORE, IR_VOID, b->local_lo_allocas[id], z, ZEUS_IR_NONE);
            (void)emit_inst(b, IR_STORE, IR_VOID, b->local_hi_allocas[id], z, ZEUS_IR_NONE);
            return;
        }
        if (lv->kind == EXPR_MEMBER && lv->type != NULL && lv->type->kind == TY_PTR &&
            lv->member.field != NULL) {
            uint32_t st_base = lv->member.is_arrow
                                   ? lower_deref_ptr_checked(b, lv->member.base,
                                                             lv->member.base->type->base,
                                                             lv->safec_flags, lv->loc)
                                   : lower_lvalue_addr(b, lv->member.base);
            uint32_t f_addr = emit_ptr_offset(b, st_base, lv->member.total_offset);
            uint32_t pv = emit_inst(b, IR_LOAD, IR_PTR, f_addr, ZEUS_IR_NONE, ZEUS_IR_NONE);
            safec_compute_member_bounds(b, lv, st_base, pv, out);
            uint32_t z = emit_const_i(b, IR_PTR, 0u);
            (void)emit_inst(b, IR_STORE, IR_VOID, f_addr, z, ZEUS_IR_NONE);
            return;
        }
        out->ptr = lower_expr(b, e);
        safec_apply_type_bounds(b, e->type, out, true);
        return;
    }

    /* Call returning a pointer: allocators, strdup, alloc_size, annotated returns, or single/nt */
    if (e->kind == EXPR_CALL && e->type != NULL && e->type->kind == TY_PTR) {
        const ZeusFunc *cf = (e->call.callee->kind == EXPR_FUNC_REF) ? e->call.callee->func_ref : NULL;
        const char *cn = (cf != NULL) ? cf->name.ptr : NULL;
        if (cn != NULL && strcmp(cn, "malloc") == 0 && e->call.arg_count == 1u) {
            uint32_t sz_v = lower_expr(b, e->call.args[0]);
            /* Zeroed malloc: call calloc(1, sz_v) */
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
            ZeusIrInst *ins = ir_alloc_inst(b->fn, IR_CALL, IR_PTR);
            ins->sym = zeus_intern(b->interner, "calloc");
            ins->arg_start = ap;
            ins->arg_count = 2u;
            ins->call_ret_ptr = ZEUS_IR_NONE;
            ins->call = ci;
            uint32_t id = ins->id;
            ir_append_inst_b(b, id);
            out->ptr = id;
            out->lo = id;
            out->hi = emit_safec_hi_from_count(b, id, sz_v, e->call.args[0]->type, 1u, true, e->loc);
            out->has_bounds = true;
            return;
        }
        if (cn != NULL && strcmp(cn, "calloc") == 0 && e->call.arg_count == 2u) {
            uint32_t *eval_args = NULL;
            uint32_t id = lower_call_general(b, e, IR_PTR, &eval_args);
            out->ptr = id;
            out->lo = id;
            out->hi = emit_safec_hi_from_mul(b, id,
                                             eval_args[0], e->call.args[0]->type,
                                             eval_args[1], e->call.args[1]->type,
                                             true, e->loc);
            out->has_bounds = true;
            return;
        }
        if (cn != NULL &&
            (strcmp(cn, "realloc") == 0 || strcmp(cn, "aligned_alloc") == 0) &&
            e->call.arg_count == 2u) {
            uint32_t *eval_args = NULL;
            uint32_t id = lower_call_general(b, e, IR_PTR, &eval_args);
            out->ptr = id;
            out->lo = id;
            out->hi = emit_safec_hi_from_count(b, id, eval_args[1], e->call.args[1]->type,
                                               1u, true, e->loc);
            out->has_bounds = true;
            return;
        }
        if (cn != NULL &&
            ((strcmp(cn, "strdup") == 0 && e->call.arg_count == 1u) ||
             (strcmp(cn, "strndup") == 0 && e->call.arg_count == 2u))) {
            uint32_t id = lower_call_general(b, e, IR_PTR, NULL);
            out->ptr = id;
            out->lo = id;
            out->hi = emit_safec_nt_scan_unbounded(b, id, true);
            out->has_bounds = true;
            out->is_nt = true;
            return;
        }
        if (cf != NULL && cf->safec != NULL && cf->safec->has_alloc_size &&
            cf->safec->alloc_size_arg1 >= 1u && cf->safec->alloc_size_arg1 <= e->call.arg_count) {
            uint32_t *eval_args = NULL;
            uint32_t id = lower_call_general(b, e, IR_PTR, &eval_args);
            uint32_t i1 = cf->safec->alloc_size_arg1 - 1u;
            uint32_t a2 = cf->safec->alloc_size_arg2;
            out->ptr = id;
            out->lo = id;
            if (a2 >= 1u && a2 <= e->call.arg_count) {
                uint32_t i2 = a2 - 1u;
                out->hi = emit_safec_hi_from_mul(b, id,
                                                 eval_args[i1], e->call.args[i1]->type,
                                                 eval_args[i2], e->call.args[i2]->type,
                                                 true, e->loc);
            } else {
                out->hi = emit_safec_hi_from_count(b, id, eval_args[i1], e->call.args[i1]->type,
                                                   1u, true, e->loc);
            }
            out->has_bounds = true;
            return;
        }
        const ZeusType *callee_fty = NULL;
        if (cf != NULL) {
            callee_fty = cf->type;
        } else if (e->call.callee->type != NULL) {
            callee_fty = (e->call.callee->type->kind == TY_PTR &&
                          e->call.callee->type->base != NULL &&
                          e->call.callee->type->base->kind == TY_FUNC)
                             ? e->call.callee->type->base
                             : e->call.callee->type;
        }
        const ZeusSafeCTypeMeta *rm = (e->type->safec != NULL)
                                          ? e->type->safec
                                          : ((callee_fty != NULL && callee_fty->ret != NULL)
                                                 ? callee_fty->ret->safec
                                                 : NULL);
        if (rm != NULL && rm->bounds_ref_param >= 0 &&
            (uint32_t)rm->bounds_ref_param < e->call.arg_count) {
            uint32_t ref_idx = (uint32_t)rm->bounds_ref_param;
            if (rm->bounds_kind == SC_BND_ENDED_BY) {
                uint32_t *eval_args = NULL;
                uint32_t id = lower_call_general(b, e, IR_PTR, &eval_args);
                out->ptr = id;
                out->lo = id;
                if (b->fn->insts[eval_args[ref_idx]].type == IR_PTR) {
                    ZeusIrType pi = b->target->ptr_size == 8u ? IR_I64 : IR_I32;
                    uint32_t p_i = emit_inst(b, IR_PTRTOINT, pi, id, ZEUS_IR_NONE, ZEUS_IR_NONE);
                    uint32_t is_null = emit_icmp(b, IR_CMP_EQ, p_i, emit_const_i(b, pi, 0u));
                    out->hi = emit_inst(b, IR_SELECT, IR_PTR, is_null,
                                        emit_const_i(b, IR_PTR, 0u), eval_args[ref_idx]);
                    out->has_bounds = true;
                }
                return;
            }
            if (rm->bounds_kind == SC_BND_COUNTED_BY || rm->bounds_kind == SC_BND_COUNTED_BY_OR_NULL ||
                rm->bounds_kind == SC_BND_SIZED_BY || rm->bounds_kind == SC_BND_SIZED_BY_OR_NULL) {
                uint32_t *eval_args = NULL;
                uint32_t id = lower_call_general(b, e, IR_PTR, &eval_args);
                uint64_t esz = (rm->bounds_kind == SC_BND_SIZED_BY ||
                                rm->bounds_kind == SC_BND_SIZED_BY_OR_NULL)
                                   ? 1u
                                   : (e->type->base != NULL && e->type->base->size > 0u
                                          ? e->type->base->size : 1u);
                bool or_null = (rm->bounds_kind == SC_BND_COUNTED_BY_OR_NULL ||
                                rm->bounds_kind == SC_BND_SIZED_BY_OR_NULL ||
                                rm->nullability == SC_NULL_NULLABLE);
                out->ptr = id;
                out->lo = id;
                out->hi = emit_safec_hi_from_count(b, id, eval_args[ref_idx],
                                                   e->call.args[ref_idx]->type, esz, or_null, e->loc);
                out->has_bounds = true;
                return;
            }
        }
        if (rm != NULL && rm->bounds_ref_param < 0) {
            uint64_t const_cnt = 0u;
            const ZeusType *cnt_ty = NULL;
            if (safec_meta_eval_const_count(rm, &const_cnt, &cnt_ty)) {
                uint32_t id = lower_call_general(b, e, IR_PTR, NULL);
                out->ptr = id;
                out->lo = id;
                out->hi = emit_safec_hi_from_const_meta(b, id, e->type, rm,
                                                        const_cnt, cnt_ty, e->loc);
                out->has_bounds = true;
                return;
            }
        }
        /* General function call returning T *: apply default __single / NT bounds from return type */
        out->ptr = lower_expr(b, e);
        safec_apply_type_bounds(b, e->type, out, true);
        return;
    }

    /* Fallback: evaluate thin pointer (callers fail closed if wide bounds are required) */
    out->ptr = lower_expr(b, e);
}

static uint64_t ir_mask_bits_u64(uint64_t v, ZeusIrType ty, const ZeusTarget *target) {
    uint32_t bits = zeus_ir_type_bits(ty, target);
    if (bits >= 64u) { return v; }
    return v & ((UINT64_C(1) << bits) - 1u);
}

static int64_t ir_sext_bits_i64(uint64_t v, ZeusIrType ty, const ZeusTarget *target) {
    uint32_t bits = zeus_ir_type_bits(ty, target);
    if (bits >= 64u) { return (int64_t)v; }
    uint64_t m = ir_mask_bits_u64(v, ty, target);
    uint64_t sign = UINT64_C(1) << (bits - 1u);
    if ((m & sign) != 0u) {
        m |= ~((UINT64_C(1) << bits) - 1u);
    }
    return (int64_t)m;
}

static bool ir_eval_const_u64(const ZeusIrFunc *fn, const ZeusTarget *target,
                              uint32_t id, uint32_t depth, uint64_t *out);

/* Decompose ptrtoint/inttoptr/copy/add/sub chains rooted at a valid local/global/sym/tls object
 * into (base_inst_id, signed_byte_offset). Used for constant-offset bounds OOB detection. */
static bool ir_eval_base_off(const ZeusIrFunc *fn, const ZeusTarget *target,
                             uint32_t id, uint32_t depth,
                             uint32_t *out_base, int64_t *out_off) {
    if (id == ZEUS_IR_NONE || id >= fn->inst_count || depth > 16u) {
        return false;
    }
    const ZeusIrInst *ins = &fn->insts[id];
    switch ((ZeusIrOp)ins->op) {
        case IR_ALLOCA:
        case IR_GLOBAL_ADDR:
        case IR_SYM_ADDR:
        case IR_TLS_ADDR:
            *out_base = id;
            *out_off = 0;
            return true;
        case IR_COPY:
        case IR_PTRTOINT:
        case IR_INTTOPTR:
            return ir_eval_base_off(fn, target, ins->a, depth + 1u, out_base, out_off);
        case IR_ADD: {
            uint32_t b = ZEUS_IR_NONE;
            int64_t off = 0;
            uint64_t c = 0u;
            if (ir_eval_base_off(fn, target, ins->a, depth + 1u, &b, &off) &&
                ir_eval_const_u64(fn, target, ins->b, depth + 1u, &c)) {
                *out_base = b;
                *out_off = (int64_t)((uint64_t)off + c);
                return true;
            }
            if (ir_eval_base_off(fn, target, ins->b, depth + 1u, &b, &off) &&
                ir_eval_const_u64(fn, target, ins->a, depth + 1u, &c)) {
                *out_base = b;
                *out_off = (int64_t)((uint64_t)off + c);
                return true;
            }
            return false;
        }
        case IR_SUB: {
            uint32_t b = ZEUS_IR_NONE;
            int64_t off = 0;
            uint64_t c = 0u;
            if (ir_eval_base_off(fn, target, ins->a, depth + 1u, &b, &off) &&
                ir_eval_const_u64(fn, target, ins->b, depth + 1u, &c)) {
                *out_base = b;
                *out_off = (int64_t)((uint64_t)off - c);
                return true;
            }
            return false;
        }
        default:
            return false;
    }
}

static bool ir_eval_const_u64(const ZeusIrFunc *fn, const ZeusTarget *target,
                              uint32_t id, uint32_t depth, uint64_t *out) {
    if (id == ZEUS_IR_NONE || id >= fn->inst_count || depth > 16u) {
        return false;
    }
    const ZeusIrInst *ins = &fn->insts[id];
    switch ((ZeusIrOp)ins->op) {
        case IR_CONST_I:
            *out = ir_mask_bits_u64(ins->imm_u64, (ZeusIrType)ins->type, target);
            return true;
        case IR_COPY:
        case IR_PTRTOINT:
        case IR_INTTOPTR:
        case IR_ZEXT:
        case IR_TRUNC: {
            uint64_t av = 0u;
            if (!ir_eval_const_u64(fn, target, ins->a, depth + 1u, &av)) { return false; }
            *out = ir_mask_bits_u64(av, (ZeusIrType)ins->type, target);
            return true;
        }
        case IR_SEXT: {
            uint64_t av = 0u;
            if (!ir_eval_const_u64(fn, target, ins->a, depth + 1u, &av)) { return false; }
            ZeusIrType sty = (ZeusIrType)fn->insts[ins->a].type;
            int64_t sv = ir_sext_bits_i64(av, sty, target);
            *out = ir_mask_bits_u64((uint64_t)sv, (ZeusIrType)ins->type, target);
            return true;
        }
        case IR_OR: {
            uint64_t av = 0u, bv = 0u;
            bool ha = ir_eval_const_u64(fn, target, ins->a, depth + 1u, &av);
            if (ha && av != 0u && (ZeusIrType)ins->type == IR_I32) {
                /* Short-circuit boolean OR when lhs is constant nonzero */
                *out = av;
                return true;
            }
            bool hb = ir_eval_const_u64(fn, target, ins->b, depth + 1u, &bv);
            if (hb && bv != 0u && (ZeusIrType)ins->type == IR_I32) {
                *out = bv;
                return true;
            }
            if (ha && hb) {
                *out = ir_mask_bits_u64(av | bv, (ZeusIrType)ins->type, target);
                return true;
            }
            return false;
        }
        case IR_AND: {
            uint64_t av = 0u, bv = 0u;
            bool ha = ir_eval_const_u64(fn, target, ins->a, depth + 1u, &av);
            if (ha && av == 0u) { *out = 0u; return true; }
            bool hb = ir_eval_const_u64(fn, target, ins->b, depth + 1u, &bv);
            if (hb && bv == 0u) { *out = 0u; return true; }
            if (ha && hb) {
                *out = ir_mask_bits_u64(av & bv, (ZeusIrType)ins->type, target);
                return true;
            }
            return false;
        }
        case IR_XOR: {
            uint64_t av = 0u, bv = 0u;
            if (!ir_eval_const_u64(fn, target, ins->a, depth + 1u, &av) ||
                !ir_eval_const_u64(fn, target, ins->b, depth + 1u, &bv)) {
                return false;
            }
            *out = ir_mask_bits_u64(av ^ bv, (ZeusIrType)ins->type, target);
            return true;
        }
        case IR_ADD: {
            uint64_t av = 0u, bv = 0u;
            if (!ir_eval_const_u64(fn, target, ins->a, depth + 1u, &av) ||
                !ir_eval_const_u64(fn, target, ins->b, depth + 1u, &bv)) {
                return false;
            }
            *out = ir_mask_bits_u64(av + bv, (ZeusIrType)ins->type, target);
            return true;
        }
        case IR_SUB: {
            uint64_t av = 0u, bv = 0u;
            if (!ir_eval_const_u64(fn, target, ins->a, depth + 1u, &av) ||
                !ir_eval_const_u64(fn, target, ins->b, depth + 1u, &bv)) {
                return false;
            }
            *out = ir_mask_bits_u64(av - bv, (ZeusIrType)ins->type, target);
            return true;
        }
        case IR_MUL: {
            uint64_t av = 0u, bv = 0u;
            if (!ir_eval_const_u64(fn, target, ins->a, depth + 1u, &av) ||
                !ir_eval_const_u64(fn, target, ins->b, depth + 1u, &bv)) {
                return false;
            }
            *out = ir_mask_bits_u64(av * bv, (ZeusIrType)ins->type, target);
            return true;
        }
        case IR_SHL: {
            uint64_t av = 0u, bv = 0u;
            if (!ir_eval_const_u64(fn, target, ins->a, depth + 1u, &av) ||
                !ir_eval_const_u64(fn, target, ins->b, depth + 1u, &bv)) {
                return false;
            }
            uint32_t bits = zeus_ir_type_bits((ZeusIrType)ins->type, target);
            uint32_t sh = (uint32_t)(bv & (bits > 0u ? (uint64_t)(bits - 1u) : 63u));
            *out = ir_mask_bits_u64(av << sh, (ZeusIrType)ins->type, target);
            return true;
        }
        case IR_ICMP: {
            if (ins->a == ins->b && ins->a != ZEUS_IR_NONE) {
                switch ((ZeusIrCmp)ins->cmp) {
                    case IR_CMP_EQ:
                    case IR_CMP_SLE:
                    case IR_CMP_SGE:
                    case IR_CMP_ULE:
                    case IR_CMP_UGE:
                        *out = 1u;
                        return true;
                    case IR_CMP_NE:
                    case IR_CMP_SLT:
                    case IR_CMP_SGT:
                    case IR_CMP_ULT:
                    case IR_CMP_UGT:
                        *out = 0u;
                        return true;
                }
            }
            uint64_t av = 0u, bv = 0u;
            if (!ir_eval_const_u64(fn, target, ins->a, depth + 1u, &av) ||
                !ir_eval_const_u64(fn, target, ins->b, depth + 1u, &bv)) {
                /* Same-object base + constant offset comparison (e.g. arr[9] vs arr + 4) */
                uint32_t ba = ZEUS_IR_NONE, bb = ZEUS_IR_NONE;
                int64_t oa = 0, ob = 0;
                const int64_t k_lim = INT64_C(1073741824); /* +/- 1 GiB non-wrapping window */
                if (ir_eval_base_off(fn, target, ins->a, depth + 1u, &ba, &oa) &&
                    ir_eval_base_off(fn, target, ins->b, depth + 1u, &bb, &ob) &&
                    ba == bb &&
                    oa >= -k_lim && oa <= k_lim && ob >= -k_lim && ob <= k_lim) {
                    bool res = false;
                    switch ((ZeusIrCmp)ins->cmp) {
                        case IR_CMP_EQ:  res = (oa == ob); break;
                        case IR_CMP_NE:  res = (oa != ob); break;
                        case IR_CMP_ULT:
                        case IR_CMP_SLT: res = (oa < ob); break;
                        case IR_CMP_ULE:
                        case IR_CMP_SLE: res = (oa <= ob); break;
                        case IR_CMP_UGT:
                        case IR_CMP_SGT: res = (oa > ob); break;
                        case IR_CMP_UGE:
                        case IR_CMP_SGE: res = (oa >= ob); break;
                    }
                    *out = res ? 1u : 0u;
                    return true;
                }
                return false;
            }
            ZeusIrType oty = (ZeusIrType)fn->insts[ins->a].type;
            uint64_t ua = ir_mask_bits_u64(av, oty, target);
            uint64_t ub = ir_mask_bits_u64(bv, oty, target);
            int64_t sa = ir_sext_bits_i64(av, oty, target);
            int64_t sb = ir_sext_bits_i64(bv, oty, target);
            bool res = false;
            switch ((ZeusIrCmp)ins->cmp) {
                case IR_CMP_EQ:  res = (ua == ub); break;
                case IR_CMP_NE:  res = (ua != ub); break;
                case IR_CMP_SLT: res = (sa < sb); break;
                case IR_CMP_SLE: res = (sa <= sb); break;
                case IR_CMP_SGT: res = (sa > sb); break;
                case IR_CMP_SGE: res = (sa >= sb); break;
                case IR_CMP_ULT: res = (ua < ub); break;
                case IR_CMP_ULE: res = (ua <= ub); break;
                case IR_CMP_UGT: res = (ua > ub); break;
                case IR_CMP_UGE: res = (ua >= ub); break;
            }
            *out = res ? 1u : 0u;
            return true;
        }
        default:
            return false;
    }
}

bool zeus_ir_eval_const_cond(const ZeusIrFunc *fn, const ZeusTarget *target,
                             uint32_t id, uint64_t *out) {
    if (fn == NULL || target == NULL || out == NULL) { return false; }
    return ir_eval_const_u64(fn, target, id, 0u, out);
}

static uint32_t ir_find_safec_trap_info_for_bb(const ZeusIrFunc *fn, uint32_t bb) {
    for (uint32_t hop = 0u; hop < 4u && bb < fn->block_count; hop++) {
        uint32_t last = fn->blocks[bb].last_inst;
        if (last == ZEUS_IR_NONE) { return UINT32_MAX; }
        const ZeusIrInst *t = &fn->insts[last];
        if (t->op == IR_TRAP && t->cmp == 1u && t->arg_start < fn->trap_info_count) {
            return t->arg_start;
        }
        if (t->op == IR_JMP && fn->blocks[bb].first_inst == last) {
            bb = t->a;
            continue;
        }
        break;
    }
    return UINT32_MAX;
}

void zeus_ir_check_always_traps(ZeusIrModule *mod, ZeusDiagList *diags) {
    if (mod == NULL || diags == NULL || !mod->safec_enabled) { return; }
    for (ZeusIrFunc *fn = mod->funcs; fn != NULL; fn = fn->next) {
        if (!fn->is_defined || fn->block_count == 0u || fn->trap_info_count == 0u) {
            continue;
        }
        uint32_t nb = fn->block_count;
        uint8_t *vis = (uint8_t *)calloc(nb, 1u);
        uint32_t *stk = (uint32_t *)malloc(sizeof(uint32_t) * nb);
        if (vis == NULL || stk == NULL) {
            free(vis);
            free(stk);
            continue;
        }
        uint32_t sp = 0u;
        vis[0] = 1u;
        stk[sp++] = 0u;
        while (sp > 0u) {
            uint32_t b = stk[--sp];
            uint32_t last = fn->blocks[b].last_inst;
            if (last == ZEUS_IR_NONE) { continue; }
            const ZeusIrInst *term = &fn->insts[last];
            if (term->op == IR_JMP) {
                uint32_t ti = ir_find_safec_trap_info_for_bb(fn, term->a);
                if (ti != UINT32_MAX && !fn->trap_infos[ti].reported) {
                    fn->trap_infos[ti].reported = true;
                    (void)zeus_diag_warnf_default(
                        diags, ZEUS_WARN_SAFEC_ALWAYS_TRAP, "safec-always-trap",
                        fn->trap_infos[ti].loc,
                        "Safe C runtime check always traps: %s",
                        fn->trap_infos[ti].reason);
                }
                if (term->a < nb && !vis[term->a]) {
                    vis[term->a] = 1u;
                    stk[sp++] = term->a;
                }
            } else if (term->op == IR_BR) {
                uint64_t cv = 0u;
                if (ir_eval_const_u64(fn, mod->target, term->a, 0u, &cv)) {
                    uint32_t tgt = (cv != 0u) ? term->b : term->c;
                    uint32_t ti = ir_find_safec_trap_info_for_bb(fn, tgt);
                    if (ti != UINT32_MAX && !fn->trap_infos[ti].reported) {
                        fn->trap_infos[ti].reported = true;
                        (void)zeus_diag_warnf_default(
                            diags, ZEUS_WARN_SAFEC_ALWAYS_TRAP, "safec-always-trap",
                            fn->trap_infos[ti].loc,
                            "Safe C runtime check always traps: %s",
                            fn->trap_infos[ti].reason);
                    }
                    if (tgt < nb && !vis[tgt]) {
                        vis[tgt] = 1u;
                        stk[sp++] = tgt;
                    }
                } else {
                    if (term->b < nb && !vis[term->b]) {
                        vis[term->b] = 1u;
                        stk[sp++] = term->b;
                    }
                    if (term->c < nb && !vis[term->c]) {
                        vis[term->c] = 1u;
                        stk[sp++] = term->c;
                    }
                }
            } else if (term->op == IR_SWITCH) {
                if (term->b < nb && !vis[term->b]) {
                    vis[term->b] = 1u;
                    stk[sp++] = term->b;
                }
                for (uint32_t k = 0u; k < term->arg_count; k++) {
                    uint32_t sb = fn->arg_pool[term->arg_start + k];
                    if (sb < nb && !vis[sb]) {
                        vis[sb] = 1u;
                        stk[sp++] = sb;
                    }
                }
            } else if (term->op == IR_INDIRECT_BR) {
                for (uint32_t k = 0u; k < term->arg_count; k++) {
                    uint32_t sb = fn->arg_pool[term->arg_start + k];
                    if (sb < nb && !vis[sb]) {
                        vis[sb] = 1u;
                        stk[sp++] = sb;
                    }
                }
            }
        }
        free(vis);
        free(stk);
    }
}

