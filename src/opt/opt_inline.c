#include "opt/opt_internal.h"

/* =========================================================================
 * Pass 8: Module-Level Small-Function Inlining (-O2)
 * ========================================================================= */

#define INLINE_MAX_BLOCKS 112u
#define INLINE_MAX_RETS   16u

static bool is_noinline_callee_name(const char *name) {
    if (name == NULL) { return false; }
    return strcmp(name, "setjmp") == 0 || strcmp(name, "_setjmp") == 0 ||
           strcmp(name, "_setjmpex") == 0 || strcmp(name, "sigsetjmp") == 0 ||
           strcmp(name, "__sigsetjmp") == 0 || strcmp(name, "longjmp") == 0 ||
           strcmp(name, "_longjmp") == 0 || strcmp(name, "siglongjmp") == 0 ||
           strcmp(name, "vfork") == 0;
}

static bool abi_ret_inlinable(const ZeusAbiType *ret_abi) {
    return ret_abi->kind == ABI_SCALAR ||
           (ret_abi->kind == ABI_STRUCT_REGS && ret_abi->size > 0u && ret_abi->size <= 16u);
}

static bool abi_param_inlinable(const ZeusAbiType *pabi) {
    return pabi->kind == ABI_SCALAR ||
           (pabi->kind == ABI_STRUCT_REGS && pabi->size > 0u && pabi->size <= 16u) ||
           (pabi->kind == ABI_STRUCT_INDIRECT && pabi->size > 0u && pabi->size <= 64u);
}

static uint32_t find_single_ret_alloca(const ZeusIrFunc *callee) {
    if (callee->ret_abi.kind != ABI_STRUCT_REGS || callee->block_count != 1u ||
        callee->ret_abi.size == 0u || callee->ret_abi.size > 16u) {
        return ZEUS_IR_NONE;
    }
    /* Ensure callee has no pointer params so caller's call_ret_ptr cannot alias any param */
    for (uint32_t i = 0u; i < callee->param_count; i++) {
        if (callee->param_types[i] == IR_PTR) { return ZEUS_IR_NONE; }
    }
    uint32_t last = callee->blocks[0].last_inst;
    if (last == ZEUS_IR_NONE || callee->insts[last].op != IR_RET) { return ZEUS_IR_NONE; }
    uint32_t rv = callee->insts[last].a;
    if (rv == ZEUS_IR_NONE || rv >= callee->inst_count) { return ZEUS_IR_NONE; }
    const ZeusIrInst *ai = &callee->insts[rv];
    if (ai->op != IR_ALLOCA || ai->is_volatile || ai->imm_u64 != (uint64_t)callee->ret_abi.size) {
        return ZEUS_IR_NONE;
    }
    return rv;
}

static void emit_inline_struct_copy(ZeusIrFunc *caller, uint32_t before_id,
                                    uint32_t dst_ptr, uint32_t src_ptr, uint32_t size) {
    uint32_t off = 0u;
    uint32_t dst_i64 = ZEUS_IR_NONE;
    uint32_t src_i64 = ZEUS_IR_NONE;
    while (off < size) {
        uint32_t rem = size - off;
        ZeusIrType lty = (rem >= 8u) ? IR_I64 : (rem >= 4u ? IR_I32 : (rem >= 2u ? IR_I16 : IR_I8));
        uint32_t step = (rem >= 8u) ? 8u : (rem >= 4u ? 4u : (rem >= 2u ? 2u : 1u));
        uint32_t sp = src_ptr;
        uint32_t dp = dst_ptr;
        if (off > 0u) {
            if (src_i64 == ZEUS_IR_NONE) {
                ZeusIrInst *p1 = zeus_ir_alloc_inst(caller, IR_PTRTOINT, IR_I64);
                p1->a = src_ptr;
                src_i64 = p1->id;
                zeus_ir_insert_before(caller, before_id, src_i64);
                ZeusIrInst *p2 = zeus_ir_alloc_inst(caller, IR_PTRTOINT, IR_I64);
                p2->a = dst_ptr;
                dst_i64 = p2->id;
                zeus_ir_insert_before(caller, before_id, dst_i64);
            }
            ZeusIrInst *co = zeus_ir_alloc_inst(caller, IR_CONST_I, IR_I64);
            co->imm_u64 = (uint64_t)off;
            uint32_t co_id = co->id;
            zeus_ir_insert_before(caller, before_id, co_id);

            ZeusIrInst *sa = zeus_ir_alloc_inst(caller, IR_ADD, IR_I64);
            sa->a = src_i64; sa->b = co_id;
            uint32_t sa_id = sa->id;
            zeus_ir_insert_before(caller, before_id, sa_id);
            ZeusIrInst *sp_i = zeus_ir_alloc_inst(caller, IR_INTTOPTR, IR_PTR);
            sp_i->a = sa_id;
            sp = sp_i->id;
            zeus_ir_insert_before(caller, before_id, sp);

            ZeusIrInst *da = zeus_ir_alloc_inst(caller, IR_ADD, IR_I64);
            da->a = dst_i64; da->b = co_id;
            uint32_t da_id = da->id;
            zeus_ir_insert_before(caller, before_id, da_id);
            ZeusIrInst *dp_i = zeus_ir_alloc_inst(caller, IR_INTTOPTR, IR_PTR);
            dp_i->a = da_id;
            dp = dp_i->id;
            zeus_ir_insert_before(caller, before_id, dp);
        }
        ZeusIrInst *ld = zeus_ir_alloc_inst(caller, IR_LOAD, lty);
        ld->a = sp;
        uint32_t ld_id = ld->id;
        zeus_ir_insert_before(caller, before_id, ld_id);
        ZeusIrInst *st = zeus_ir_alloc_inst(caller, IR_STORE, IR_VOID);
        st->a = dp;
        st->b = ld_id;
        uint32_t st_id = st->id;
        zeus_ir_insert_before(caller, before_id, st_id);
        off += step;
    }
}

static uint32_t inline_candidate_cost(const ZeusIrFunc *callee, uint32_t max_blocks,
                                      uint32_t max_rets, uint32_t max_cost,
                                      bool allow_alloca, bool allow_calls) {
    if (!callee->is_defined || callee->is_variadic || callee->is_weak ||
        callee->is_noinline || is_noinline_callee_name(callee->name.ptr) ||
        callee->has_indirect_br || callee->has_dyn_alloca ||
        callee->block_count == 0u || callee->block_count > max_blocks ||
        !abi_ret_inlinable(&callee->ret_abi)) {
        return UINT32_MAX;
    }
    /* Non-static same-TU functions may only be inlined when small & call-free (leaf) */
    if (!callee->is_static && (allow_alloca || allow_calls || max_cost > 48u || max_blocks > 16u)) {
        return UINT32_MAX;
    }
    for (uint32_t i = 0u; i < callee->param_count; i++) {
        if (callee->is_static ? !abi_param_inlinable(&callee->param_abis[i])
                              : callee->param_abis[i].kind != ABI_SCALAR) {
            return UINT32_MAX;
        }
    }
    uint32_t body_cost = 0u;
    uint32_t ret_cnt = 0u;
    uint32_t alloca_cnt = 0u;
    uint64_t alloca_bytes = 0u;
    uint32_t seen_allocas[8];
    for (uint32_t cb = 0u; cb < callee->block_count; cb++) {
        if (callee->blocks[cb].first_inst == ZEUS_IR_NONE) { return UINT32_MAX; }
        for (uint32_t c = callee->blocks[cb].first_inst; c != ZEUS_IR_NONE;
             c = callee->insts[c].next_inst) {
            const ZeusIrInst *ins = &callee->insts[c];
            switch (ins->op) {
                case IR_ARG:
                    if (ins->imm_u64 < callee->param_count &&
                        callee->param_abis[ins->imm_u64].kind != ABI_SCALAR) {
                        if (cb != 0u) { return UINT32_MAX; }
                        if (ins->a != ZEUS_IR_NONE) {
                            bool found = false;
                            for (uint32_t k = 0u; k < alloca_cnt && k < 8u; k++) {
                                if (seen_allocas[k] == ins->a) { found = true; break; }
                            }
                            if (!found || ins->a >= callee->inst_count ||
                                callee->insts[ins->a].imm_u64 < callee->param_abis[ins->imm_u64].size) {
                                return UINT32_MAX;
                            }
                        }
                    }
                    break;
                case IR_NOP:
                case IR_COPY:
                case IR_CONST_I:
                case IR_CONST_F:
                case IR_PTRTOINT:
                case IR_INTTOPTR:
                    break;
                case IR_RET:
                    ret_cnt++;
                    break;
                case IR_PHI:
                    if (cb == 0u) { return UINT32_MAX; }
                    body_cost++;
                    break;
                case IR_JMP:
                    if (ins->a == 0u) { return UINT32_MAX; }
                    break;
                case IR_BR:
                    if (ins->b == 0u || ins->c == 0u) { return UINT32_MAX; }
                    body_cost++;
                    break;
                case IR_ALLOCA:
                    if (!allow_alloca || cb != 0u || alloca_cnt >= 6u ||
                        ins->imm_u64 > 128u || alloca_bytes + ins->imm_u64 > 192u) {
                        return UINT32_MAX;
                    }
                    seen_allocas[alloca_cnt++] = c;
                    alloca_bytes += ins->imm_u64;
                    body_cost += 2u;
                    break;
                case IR_VA_START:
                case IR_VA_ARG:
                case IR_FRAME_ADDR:
                case IR_SRET_PTR:
                case IR_SWITCH:
                    return UINT32_MAX;
                case IR_UNREACHABLE:
                case IR_TRAP:
                    break;
                case IR_CALL:
                    if (!allow_calls || ins->call_ret_ptr != ZEUS_IR_NONE ||
                        ins->sym.ptr == callee->name.ptr ||
                        is_noinline_callee_name(ins->sym.ptr)) {
                        return UINT32_MAX;
                    }
                    body_cost += 4u;
                    break;
                default:
                    body_cost++;
                    break;
            }
            if (body_cost > max_cost) { return UINT32_MAX; }
        }
    }
    if (ret_cnt < 1u || ret_cnt > max_rets) { return UINT32_MAX; }
    return body_cost;
}

typedef struct InlineMapEntry {
    const char *name_ptr;
    ZeusIrFunc *fn;
    uint32_t cost;
    uint32_t call_count;
    uint32_t orig_inst_count;
    bool is_tiny;
    bool is_small;
    bool is_single;
    bool is_duo;
    bool is_sroa_cand;
    bool has_calls;
    bool has_non_tail_calls;
    bool adds_alloca;
    uint8_t mem_flags; /* bit2=call, bit3=store/alloca, bit4=load, bit5=i8/i32 load */
} InlineMapEntry;

static bool inline_callee_adds_alloca(const ZeusIrFunc *f, bool has_alloca) {
    if (has_alloca) { return true; }
    for (uint32_t pi = 0u; pi < f->param_count; pi++) {
        if (f->param_abis[pi].kind != ABI_SCALAR) { return true; }
    }
    return false;
}

static uint32_t resolve_inline_rep(const uint32_t *rep_map, uint32_t rep_cap, uint32_t v) {
    for (uint32_t guard = 0u; guard < 64u && v < rep_cap; guard++) {
        uint32_t nxt = rep_map[v];
        if (nxt == ZEUS_IR_NONE) { break; }
        v = nxt;
    }
    return v;
}

static bool is_tail_call_in_fn(const ZeusIrFunc *f, uint32_t call_id,
                               const uint32_t *rep_map, uint32_t rep_cap) {
    uint32_t nx = f->insts[call_id].next_inst;
    while (nx != ZEUS_IR_NONE && f->insts[nx].op == IR_NOP) {
        nx = f->insts[nx].next_inst;
    }
    if (nx == ZEUS_IR_NONE) { return false; }
    const ZeusIrInst *ni = &f->insts[nx];
    if (ni->op == IR_RET) {
        uint32_t ra = ni->a;
        if (ra != ZEUS_IR_NONE && rep_map != NULL) {
            ra = resolve_inline_rep(rep_map, rep_cap, ra);
        }
        return ra == ZEUS_IR_NONE || ra == call_id;
    }
    if (ni->op == IR_JMP && ni->a < f->block_count) {
        uint32_t r = ni->a;
        uint32_t rf = f->blocks[r].first_inst;
        uint32_t rl = f->blocks[r].last_inst;
        if (rf == ZEUS_IR_NONE || rl == ZEUS_IR_NONE || f->insts[rl].op != IR_RET) {
            return false;
        }
        uint32_t ra = f->insts[rl].a;
        if (ra != ZEUS_IR_NONE && rep_map != NULL) {
            ra = resolve_inline_rep(rep_map, rep_cap, ra);
        }
        if (rf == rl) {
            return ra == ZEUS_IR_NONE || ra == call_id;
        }
        if (f->insts[rf].op == IR_PHI && f->insts[rf].next_inst == rl && ra == rf) {
            uint32_t cb = f->insts[call_id].block_id;
            const ZeusIrInst *phi = &f->insts[rf];
            for (uint32_t k = 0u; k < phi->arg_count; k += 2u) {
                if (f->arg_pool[phi->arg_start + k] == cb) {
                    uint32_t pv = f->arg_pool[phi->arg_start + k + 1u];
                    if (rep_map != NULL) { pv = resolve_inline_rep(rep_map, rep_cap, pv); }
                    return pv == call_id;
                }
            }
        }
    }
    return false;
}

static bool callee_has_non_tail_calls(const ZeusIrFunc *f) {
    for (uint32_t b = 0u; b < f->block_count; b++) {
        for (uint32_t c = f->blocks[b].first_inst; c != ZEUS_IR_NONE; c = f->insts[c].next_inst) {
            if (f->insts[c].op != IR_CALL) { continue; }
            if (!is_tail_call_in_fn(f, c, NULL, 0u)) { return true; }
        }
    }
    return false;
}

static uint32_t inline_ptr_hash(const void *p) {
    uintptr_t x = (uintptr_t)p;
    x ^= x >> 16;
    x *= (uintptr_t)0x45d9f3bu;
    x ^= x >> 16;
    return (uint32_t)x;
}

static InlineMapEntry *inline_map_get(InlineMapEntry *tab, uint32_t mask,
                                      const char *name_ptr) {
    uint32_t idx = inline_ptr_hash(name_ptr) & mask;
    while (tab[idx].name_ptr != NULL) {
        if (tab[idx].name_ptr == name_ptr) { return &tab[idx]; }
        idx = (idx + 1u) & mask;
    }
    return NULL;
}

static bool inline_analyze_fn(const ZeusIrFunc *callee, uint32_t *out_cost,
                              uint32_t *out_rets, uint32_t *out_hot_blocks,
                              bool *out_has_alloca, bool *out_has_calls,
                              uint8_t *out_mem_flags) {
    if (!callee->is_defined || callee->is_variadic || callee->is_weak ||
        callee->is_noinline || is_noinline_callee_name(callee->name.ptr) ||
        callee->has_indirect_br || callee->has_dyn_alloca || callee->block_count == 0u ||
        callee->block_count > INLINE_MAX_BLOCKS ||
        !abi_ret_inlinable(&callee->ret_abi)) {
        return false;
    }
    bool has_struct_param = false;
    for (uint32_t i = 0u; i < callee->param_count; i++) {
        if (callee->is_static ? !abi_param_inlinable(&callee->param_abis[i])
                              : callee->param_abis[i].kind != ABI_SCALAR) {
            return false;
        }
        if (callee->param_abis[i].kind != ABI_SCALAR) { has_struct_param = true; }
    }
    uint32_t body_cost = 0u;
    uint32_t ret_cnt = 0u;
    uint32_t hot_blocks = 0u;
    uint32_t alloca_cnt = 0u;
    uint64_t alloca_bytes = 0u;
    uint32_t seen_allocas[8];
    bool has_calls = false;
    uint8_t mem_flags = has_struct_param ? (8u | 16u) : 0u;
    for (uint32_t cb = 0u; cb < callee->block_count; cb++) {
        if (callee->blocks[cb].first_inst == ZEUS_IR_NONE) { return false; }
        uint32_t last_c = callee->blocks[cb].last_inst;
        if (last_c == ZEUS_IR_NONE ||
            (callee->insts[last_c].op != IR_TRAP && callee->insts[last_c].op != IR_UNREACHABLE)) {
            hot_blocks++;
        }
        for (uint32_t c = callee->blocks[cb].first_inst; c != ZEUS_IR_NONE;
             c = callee->insts[c].next_inst) {
            const ZeusIrInst *ins = &callee->insts[c];
            switch (ins->op) {
                case IR_ARG:
                    if (ins->imm_u64 < callee->param_count &&
                        callee->param_abis[ins->imm_u64].kind != ABI_SCALAR) {
                        if (cb != 0u) { return false; }
                        if (ins->a != ZEUS_IR_NONE) {
                            bool found = false;
                            for (uint32_t k = 0u; k < alloca_cnt && k < 8u; k++) {
                                if (seen_allocas[k] == ins->a) { found = true; break; }
                            }
                            if (!found || ins->a >= callee->inst_count ||
                                callee->insts[ins->a].imm_u64 < callee->param_abis[ins->imm_u64].size) {
                                return false;
                            }
                        }
                    }
                    break;
                case IR_NOP:
                case IR_COPY:
                case IR_CONST_I:
                case IR_CONST_F:
                case IR_PTRTOINT:
                case IR_INTTOPTR:
                    break;
                case IR_RET:
                    ret_cnt++;
                    break;
                case IR_PHI:
                    if (cb == 0u) { return false; }
                    body_cost++;
                    break;
                case IR_JMP:
                    if (ins->a == 0u) { return false; }
                    break;
                case IR_BR:
                    if (ins->b == 0u || ins->c == 0u) { return false; }
                    body_cost++;
                    break;
                case IR_ALLOCA:
                    if (cb != 0u || alloca_cnt >= 6u ||
                        ins->imm_u64 > 128u || alloca_bytes + ins->imm_u64 > 192u) {
                        return false;
                    }
                    seen_allocas[alloca_cnt++] = c;
                    alloca_bytes += ins->imm_u64;
                    mem_flags |= 8u;
                    body_cost += 2u;
                    break;
                case IR_LOAD:
                case IR_VLOAD:
                    mem_flags |= 16u;
                    if (ins->op == IR_LOAD && ins->type == IR_I8) { mem_flags |= 32u; }
                    body_cost++;
                    break;
                case IR_STORE:
                case IR_VSTORE:
                    mem_flags |= 8u;
                    body_cost++;
                    break;
                case IR_CAS:
                case IR_ATOMIC_LOAD:
                case IR_ATOMIC_STORE:
                case IR_ATOMIC_RMW:
                case IR_ATOMIC_LOAD16:
                case IR_ATOMIC_STORE16:
                case IR_ATOMIC_CAS16:
                case IR_FENCE:
                case IR_CPUID:
                case IR_GS_LOAD:
                    mem_flags |= 8u;
                    body_cost += 2u;
                    break;
                case IR_VA_START:
                case IR_VA_ARG:
                case IR_FRAME_ADDR:
                case IR_SRET_PTR:
                case IR_SWITCH:
                    return false;
                case IR_UNREACHABLE:
                case IR_TRAP:
                    /* Cold Safe C / UBSan trap block: allow inlining small helpers! */
                    break;
                case IR_CALL:
                    if (ins->call_ret_ptr != ZEUS_IR_NONE ||
                        ins->sym.ptr == callee->name.ptr ||
                        is_noinline_callee_name(ins->sym.ptr)) {
                        return false;
                    }
                    has_calls = true;
                    mem_flags |= 8u;
                    if (ins->sym.ptr != NULL &&
                        (ins->sym.ptr[0] == 'm' || ins->sym.ptr[0] == '_' || ins->sym.ptr[0] == 'b') &&
                        (strcmp(ins->sym.ptr, "memset") == 0 || strcmp(ins->sym.ptr, "memcpy") == 0 ||
                         strcmp(ins->sym.ptr, "memmove") == 0 || strcmp(ins->sym.ptr, "memcmp") == 0 ||
                         strcmp(ins->sym.ptr, "bcmp") == 0 ||
                         strcmp(ins->sym.ptr, "__builtin_memset") == 0 ||
                         strcmp(ins->sym.ptr, "__builtin_memcpy") == 0 ||
                         strcmp(ins->sym.ptr, "__builtin_memmove") == 0 ||
                         strcmp(ins->sym.ptr, "__builtin_memcmp") == 0)) {
                        mem_flags |= 4u;
                    }
                    body_cost += 4u;
                    break;
                default:
                    body_cost++;
                    break;
            }
            if (body_cost > 520u) { return false; }
        }
    }
    if (ret_cnt < 1u || ret_cnt > INLINE_MAX_RETS) { return false; }
    *out_cost = body_cost;
    *out_rets = ret_cnt;
    *out_hot_blocks = hot_blocks;
    *out_has_alloca = (alloca_cnt > 0u);
    *out_has_calls = has_calls;
    *out_mem_flags = mem_flags;
    return true;
}

static uint32_t inline_copy_trap_info(ZeusIrFunc *caller, const ZeusIrTrapInfo *src_ti) {
    if (caller == NULL || src_ti == NULL) { return 0u; }
    if (caller->trap_info_count >= caller->trap_info_cap) {
        uint32_t nc = (caller->trap_info_cap == 0u) ? 8u : caller->trap_info_cap * 2u;
        ZeusIrTrapInfo *nt = (ZeusIrTrapInfo *)realloc(
            caller->trap_infos, (size_t)nc * sizeof(ZeusIrTrapInfo));
        if (nt == NULL) { return UINT32_MAX; }
        caller->trap_infos = nt;
        caller->trap_info_cap = nc;
    }
    uint32_t idx = caller->trap_info_count++;
    caller->trap_infos[idx] = *src_ti;
    caller->trap_infos[idx].reported = false;
    return idx;
}

bool zeus_opt_pass_inline_module(ZeusIrModule *mod, ZeusArena *ar, int max_rounds,
                                bool opt_size, uint8_t *ever_inlined, bool verify_each,
                                ZeusDiagList *diags, bool *out_verify_failed) {
    if (mod->func_count < 2u || max_rounds <= 0) { return false; }

    /* Step 1: Single-pass analysis of all candidate functions (reused across rounds!) */
    uint32_t cap = 16u;
    while (cap < mod->func_count * 2u) { cap *= 2u; }
    uint32_t mask = cap - 1u;
    InlineMapEntry *tab = ZEUS_ARENA_NEW_ARRAY(ar, InlineMapEntry, cap);
    uint32_t cand_cnt = 0u;
    for (ZeusIrFunc *f = mod->funcs; f != NULL; f = f->next) {
        if (!f->is_defined || f->name.ptr == NULL) { continue; }
        uint32_t cost = 0u, rets = 0u, hot_bbs = 0u;
        bool has_alloca = false, has_calls = false;
        uint8_t mem_flags = 0u;
        bool ok = inline_analyze_fn(f, &cost, &rets, &hot_bbs, &has_alloca, &has_calls, &mem_flags);
        if (ok && !f->is_static &&
            (hot_bbs > 16u || rets > 8u || cost > 48u || has_alloca || has_calls)) {
            ok = false;
        }
        /* Always reserve a slot for static defined functions so Step 2 counts their
         * call_count accurately even if they only become eligible after Round 0
         * bottom-up inlining + simplification (e.g. zb_slab_try_alloc!). */
        if (!ok && !f->is_static) { continue; }
        uint32_t idx = inline_ptr_hash(f->name.ptr) & mask;
        while (tab[idx].name_ptr != NULL) { idx = (idx + 1u) & mask; }
        tab[idx].name_ptr = f->name.ptr;
        if (ok) {
            tab[idx].fn = f;
            tab[idx].cost = cost;
            tab[idx].orig_inst_count = f->inst_count;
            tab[idx].has_calls = has_calls;
            tab[idx].mem_flags = mem_flags;
            tab[idx].is_duo = has_alloca; /* temporarily stash has_alloca; overwritten below */
            tab[idx].is_single = (rets <= 12u); /* temporarily stash rets <= 12 */
            tab[idx].is_small = (rets <= 6u);   /* temporarily stash rets <= 6 */
            tab[idx].is_tiny = (rets <= 4u);    /* temporarily stash rets <= 4 */
            cand_cnt++;
        } else {
            tab[idx].fn = NULL;
        }
    }
    if (cand_cnt == 0u) { return false; }

    /* Step 2: Count direct call sites per candidate ONCE */
    for (ZeusIrFunc *f = mod->funcs; f != NULL; f = f->next) {
        if (!f->is_defined || f->block_count == 0u) { continue; }
        for (uint32_t b = 0u; b < f->block_count; b++) {
            for (uint32_t c = f->blocks[b].first_inst; c != ZEUS_IR_NONE;
                 c = f->insts[c].next_inst) {
                const ZeusIrInst *ins = &f->insts[c];
                if (ins->op == IR_CALL && ins->sym.ptr != NULL) {
                    InlineMapEntry *e = inline_map_get(tab, mask, ins->sym.ptr);
                    if (e != NULL) { e->call_count++; }
                } else if ((ins->op == IR_GLOBAL_ADDR || ins->op == IR_TLS_ADDR) && ins->sym.ptr != NULL) {
                    InlineMapEntry *e = inline_map_get(tab, mask, ins->sym.ptr);
                    if (e != NULL) { e->call_count += 2u; }
                }
            }
        }
    }
    for (uint32_t i = 0u; i < cap; i++) {
        if (tab[i].fn == NULL) { continue; }
        ZeusIrFunc *f = tab[i].fn;
        uint32_t cost = tab[i].cost;
        bool has_calls = tab[i].has_calls;
        bool has_alloca = tab[i].is_duo;
        bool rets_le12 = tab[i].is_single;
        bool rets_le6 = tab[i].is_small;
        tab[i].adds_alloca = inline_callee_adds_alloca(f, has_alloca);
        if (!f->is_static) {
            if (opt_size && (f->block_count != 1u || cost > 6u || has_alloca || has_calls)) {
                tab[i].fn = NULL;
                continue;
            }
            tab[i].is_tiny = (f->block_count == 1u && cost <= 8u && f->inst_count <= 24u);
            tab[i].is_small = !opt_size && (cost <= 48u);
            tab[i].is_single = false;
            tab[i].is_duo = false;
            tab[i].has_calls = false;
            tab[i].has_non_tail_calls = false;
            continue;
        }
        bool single = (tab[i].call_count == 1u);
        if (opt_size) {
            bool tiny_sz = (!has_alloca && !has_calls && f->block_count == 1u &&
                            cost <= 6u && f->inst_count <= 20u);
            if (!single && !tiny_sz) {
                tab[i].fn = NULL;
                continue;
            }
            tab[i].is_tiny = tiny_sz;
            tab[i].is_small = false;
            tab[i].is_single = single;
            tab[i].is_duo = false;
            tab[i].has_calls = has_calls;
            tab[i].has_non_tail_calls = has_calls && callee_has_non_tail_calls(f);
            continue;
        }
        bool duo = (tab[i].call_count <= 2u);
        bool few = (tab[i].call_count <= 16u);
        bool is_small_sret = (f->ret_abi.kind == ABI_STRUCT_REGS && !has_calls &&
                              f->block_count <= 8u && cost <= 48u);
        bool has_small_param_alloca = false;
        for (uint32_t pi = 0u; pi < f->param_count; pi++) {
            if (f->param_abis[pi].kind != ABI_SCALAR) { has_small_param_alloca = true; break; }
        }
        bool is_tiny_alloca_leaf = (!has_calls && f->block_count == 1u && cost <= 12u);
        bool ok_alloca = (!has_alloca || is_small_sret || has_small_param_alloca || is_tiny_alloca_leaf);
        bool ok_small = ok_alloca &&
                        (few ? (f->block_count <= 14u && rets_le6 && cost <= 56u)
                             : (f->block_count <= 8u && rets_le6 && cost <= 32u));
        bool ok_leaf = ok_alloca && !has_calls && rets_le12 &&
                       (few ? (f->block_count <= 24u && cost <= 88u)
                            : (f->block_count <= 16u && cost <= 58u));
        bool ok_duo = duo && f->block_count <= 24u && rets_le12 && cost <= 140u;
        bool ok_sroa = few && f->block_count <= 24u && rets_le12 && cost <= 112u;
        if (!single && !ok_small && !ok_leaf && !ok_duo && !ok_sroa) {
            tab[i].fn = NULL;
            continue;
        }
        tab[i].is_tiny = (ok_leaf && f->block_count == 1u &&
                          ((is_small_sret || is_tiny_alloca_leaf) ? (cost <= 24u && f->inst_count <= 40u)
                                                                  : (cost <= 8u && f->inst_count <= 24u)));
        tab[i].is_small = ok_small;
        tab[i].is_single = single;
        tab[i].is_duo = ok_duo;
        tab[i].is_sroa_cand = ok_sroa;
        tab[i].has_calls = has_calls;
        tab[i].has_non_tail_calls = has_calls && callee_has_non_tail_calls(f);
    }

    uint8_t *prev_round = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, mod->func_count);
    uint8_t *cur_round = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, mod->func_count);
    ZeusArena caller_ar;
    zeus_arena_init(&caller_ar, 64u * 1024u);
    bool any_inlined_ever = false;

    for (int round = 0; round < max_rounds; round++) {
        bool any_newly_promoted = false;
        if (round > 0) {
            /* Bottom-up simplification of static helpers modified in the previous round
             * so 2-level helpers (e.g. caller -> static helper -> checked_math) shrink,
             * promote allocas, and become eligible for inlining in this round! */
            uint32_t fi_clean = 0u;
            for (ZeusIrFunc *f = mod->funcs; f != NULL; f = f->next, fi_clean++) {
                if (!prev_round[fi_clean] || !f->is_defined || !f->is_static ||
                    f->block_count == 0u || f->block_count > 96u || f->inst_count > 1024u) {
                    continue;
                }
                InlineMapEntry *ent = inline_map_get(tab, mask, f->name.ptr);
                if (ent == NULL || ent->call_count == 0u) { continue; }
                zeus_arena_reset(&caller_ar);
                (void)zeus_opt_pass_const_fold_and_simplify(f, &caller_ar);
                if (f->block_count >= 3u && !f->has_indirect_br) {
                    (void)zeus_opt_pass_if_convert(f, mod->target, &caller_ar);
                }
                if (f->block_count > 1u) {
                    (void)zeus_opt_pass_cfg_simplify(f, &caller_ar);
                }
                bool f_has_alloca = false;
                for (uint32_t ac = f->blocks[0].first_inst; ac != ZEUS_IR_NONE;
                     ac = f->insts[ac].next_inst) {
                    if (f->insts[ac].op == IR_ALLOCA) { f_has_alloca = true; break; }
                }
                if (f_has_alloca) {
                    CfgInfo fcfg;
                    zeus_opt_cfg_build(f, &caller_ar, &fcfg);
                    bool s1 = zeus_opt_pass_sroa(f, mod->target, &caller_ar, &fcfg);
                    bool m1 = zeus_opt_pass_mem2reg(f, mod->target, &caller_ar, &fcfg);
                    if (s1 || m1) {
                        (void)zeus_opt_pass_const_fold_and_simplify(f, &caller_ar);
                        if (f->block_count >= 3u && !f->has_indirect_br) {
                            (void)zeus_opt_pass_if_convert(f, mod->target, &caller_ar);
                        }
                        if (f->block_count > 1u) {
                            (void)zeus_opt_pass_cfg_simplify(f, &caller_ar);
                        }
                    }
                }
                (void)zeus_opt_pass_dce(f, &caller_ar);
                /* CRITICAL: compact away empty blocks left by cfg_simplify so
                 * inline_analyze_fn never rejects simplified helpers on empty block slots! */
                if (f->block_count > 1u) {
                    zeus_opt_pass_reorder_blocks_rpo(f, &caller_ar);
                }
                zeus_opt_compact_insts(f, &caller_ar);
                if (verify_each && !zeus_ir_verify_func(f, diags)) {
                    zeus_arena_free(&caller_ar);
                    *out_verify_failed = true;
                    return false;
                }
                bool was_null = (ent->fn == NULL);
                uint32_t cost = 0u, rets = 0u, hot_bbs = 0u;
                bool has_alloca = false, has_calls = false;
                uint8_t mem_flags = 0u;
                if (!inline_analyze_fn(f, &cost, &rets, &hot_bbs, &has_alloca, &has_calls, &mem_flags)) {
                    ent->fn = NULL;
                    continue;
                }
                bool single = (ent->call_count == 1u);
                ent->adds_alloca = inline_callee_adds_alloca(f, has_alloca);
                if (opt_size) {
                    bool tiny_sz = (!has_alloca && !has_calls && f->block_count == 1u &&
                                    cost <= 6u && f->inst_count <= 20u);
                    if (!single && !tiny_sz) { ent->fn = NULL; continue; }
                    ent->fn = f;
                    ent->cost = cost;
                    ent->orig_inst_count = f->inst_count;
                    ent->is_tiny = tiny_sz;
                    ent->is_small = false;
                    ent->is_single = single;
                    ent->is_duo = false;
                    ent->is_sroa_cand = false;
                    ent->has_calls = has_calls;
                    ent->has_non_tail_calls = has_calls && callee_has_non_tail_calls(f);
                    ent->mem_flags = mem_flags;
                    if (was_null) { any_newly_promoted = true; }
                    continue;
                }
                bool duo = (ent->call_count <= 2u);
                bool few = (ent->call_count <= 16u);
                bool is_small_sret = (f->ret_abi.kind == ABI_STRUCT_REGS && !has_calls &&
                                      f->block_count <= 8u && cost <= 48u);
                bool has_small_param_alloca = false;
                for (uint32_t pi = 0u; pi < f->param_count; pi++) {
                    if (f->param_abis[pi].kind != ABI_SCALAR) { has_small_param_alloca = true; break; }
                }
                bool is_tiny_alloca_leaf = (!has_calls && f->block_count == 1u && cost <= 12u);
                bool ok_alloca = (!has_alloca || is_small_sret || has_small_param_alloca || is_tiny_alloca_leaf);
                bool ok_small = ok_alloca &&
                                (few ? (f->block_count <= 14u && rets <= 6u && cost <= 56u)
                                     : (f->block_count <= 8u && rets <= 6u && cost <= 32u));
                bool ok_leaf = ok_alloca && !has_calls && rets <= 12u &&
                               (few ? (f->block_count <= 24u && cost <= 88u)
                                    : (f->block_count <= 16u && cost <= 58u));
                bool ok_duo = duo && f->block_count <= 24u && rets <= 12u && cost <= 140u;
                bool ok_sroa = few && f->block_count <= 24u && rets <= 12u && cost <= 112u;
                /* Never promote a previously-ineligible large/cold function (was_null) that
                 * still contains calls or exceeds small helper bounds (e.g. zb_map_grow,
                 * zb_arena_new_slab), which would bloat hot callers' prologues & spills! */
                if (was_null) {
                    bool ok_promo_single = single && !has_calls && f->block_count <= 20u && cost <= 88u;
                    if (!ok_promo_single && !ok_leaf && !(ok_small && !has_calls)) {
                        ent->fn = NULL;
                        continue;
                    }
                    single = ok_promo_single;
                    ok_duo = ok_duo && !has_calls;
                    ok_sroa = ok_sroa && !has_calls;
                } else if (!single && !ok_small && !ok_leaf && !ok_duo && !ok_sroa) {
                    ent->fn = NULL;
                    continue;
                }
                ent->fn = f;
                ent->cost = cost;
                ent->orig_inst_count = f->inst_count;
                ent->is_tiny = (ok_leaf && f->block_count == 1u &&
                                ((is_small_sret || is_tiny_alloca_leaf) ? (cost <= 24u && f->inst_count <= 40u)
                                                                        : (cost <= 8u && f->inst_count <= 24u)));
                ent->is_small = ok_small;
                ent->is_single = single;
                ent->is_duo = ok_duo;
                ent->is_sroa_cand = ok_sroa;
                ent->has_calls = has_calls;
                ent->has_non_tail_calls = has_calls && callee_has_non_tail_calls(f);
                ent->mem_flags = mem_flags;
                if (was_null || !has_calls) { any_newly_promoted = true; }
            }
            /* Incrementally refresh any remaining tab entries whose callee grew in previous round */
            for (uint32_t i = 0u; i < cap; i++) {
                if (tab[i].fn == NULL || tab[i].fn->inst_count == tab[i].orig_inst_count) {
                    continue;
                }
                ZeusIrFunc *f = tab[i].fn;
                uint32_t cost = 0u, rets = 0u, hot_bbs = 0u;
                bool has_alloca = false, has_calls = false;
                uint8_t mem_flags = 0u;
                if (!inline_analyze_fn(f, &cost, &rets, &hot_bbs, &has_alloca, &has_calls, &mem_flags)) {
                    tab[i].fn = NULL;
                    continue;
                }
                tab[i].cost = cost;
                tab[i].orig_inst_count = f->inst_count;
                tab[i].has_calls = has_calls;
                tab[i].adds_alloca = inline_callee_adds_alloca(f, has_alloca);
                tab[i].mem_flags = mem_flags;
                if (!f->is_static) {
                    if (hot_bbs > 16u || rets > 8u || cost > 48u || has_alloca || has_calls) {
                        tab[i].fn = NULL;
                    } else {
                        tab[i].is_tiny = (hot_bbs == 1u && cost <= 8u && f->inst_count <= 24u);
                        tab[i].is_small = true;
                    }
                    continue;
                }
                bool single = tab[i].is_single;
                bool duo = (tab[i].call_count <= 2u);
                bool few = (tab[i].call_count <= 16u);
                bool is_small_sret = (f->ret_abi.kind == ABI_STRUCT_REGS && !has_calls &&
                                      f->block_count <= 8u && cost <= 48u);
                bool has_small_param_alloca = false;
                for (uint32_t pi = 0u; pi < f->param_count; pi++) {
                    if (f->param_abis[pi].kind != ABI_SCALAR) { has_small_param_alloca = true; break; }
                }
                bool ok_alloca = (!has_alloca || is_small_sret || has_small_param_alloca);
                bool ok_small = ok_alloca &&
                                (few ? (f->block_count <= 14u && rets <= 6u && cost <= 56u)
                                     : (f->block_count <= 8u && rets <= 6u && cost <= 32u));
                bool ok_leaf = ok_alloca && !has_calls && rets <= 12u &&
                               (few ? (f->block_count <= 24u && cost <= 88u)
                                    : (f->block_count <= 16u && cost <= 58u));
                bool ok_duo = duo && f->block_count <= 24u && rets <= 12u && cost <= 140u;
                bool ok_sroa = few && f->block_count <= 24u && rets <= 12u && cost <= 112u;
                if (!single && !ok_small && !ok_leaf && !ok_duo && !ok_sroa) {
                    tab[i].fn = NULL;
                    continue;
                }
                tab[i].is_tiny = (ok_leaf && f->block_count == 1u &&
                                  (is_small_sret ? (cost <= 24u && f->inst_count <= 40u)
                                                 : (cost <= 8u && f->inst_count <= 24u)));
                tab[i].is_small = ok_small;
                tab[i].is_duo = ok_duo;
                tab[i].is_sroa_cand = ok_sroa;
                tab[i].has_non_tail_calls = has_calls && callee_has_non_tail_calls(f);
            }
            memset(cur_round, 0, mod->func_count);
        }

        bool round_any = false;
        uint32_t fn_idx = 0u;
        for (ZeusIrFunc *caller = mod->funcs; caller != NULL; caller = caller->next, fn_idx++) {
            if (!caller->is_defined || caller->block_count == 0u || caller->inst_count > 24576u) {
                continue;
            }
            if (round > 0 && !prev_round[fn_idx] && !any_newly_promoted) {
                continue;
            }
        uint32_t caller_call_cnt = 0u;
        bool caller_has_loop = false;
        bool caller_stats_done = false;
        bool caller_is_small_wrapper = false;
        const InlineMapEntry *caller_ent = inline_map_get(tab, mask, caller->name.ptr);
        if (caller_ent != NULL && caller_ent->call_count >= 2u && caller->inst_count <= 80u) {
            caller_is_small_wrapper = true;
        }
        zeus_arena_reset(&caller_ar);
        uint32_t *rep_map = NULL;
        uint32_t rep_cap = 0u;
        bool has_reps = false;
        uint32_t tiny_inlined = 0u;
        uint32_t med_inlined = 0u;
        uint8_t inl_flags = 0u;

        for (uint32_t b = 0u; b < caller->block_count && (tiny_inlined < 512u || med_inlined < 48u); b++) {
            uint32_t cur = caller->blocks[b].first_inst;
            while (cur != ZEUS_IR_NONE && (tiny_inlined < 512u || med_inlined < 48u)) {
                uint32_t next = caller->insts[cur].next_inst;
                const ZeusIrInst *cins = &caller->insts[cur];
                if (cins->op != IR_CALL || cins->sym.ptr == NULL) {
                    cur = next;
                    continue;
                }
                const InlineMapEntry *ent = inline_map_get(tab, mask, cins->sym.ptr);
                if (ent == NULL || ent->fn == NULL || ent->fn == caller ||
                    cins->arg_count != ent->fn->param_count) {
                    cur = next;
                    continue;
                }
                bool is_struct_regs_call = (ent->fn->ret_abi.kind == ABI_STRUCT_REGS);
                if (is_struct_regs_call) {
                    if (cins->call_ret_ptr == ZEUS_IR_NONE || cins->type != IR_VOID ||
                        cins->call == NULL || cins->call->ret_abi.kind != ABI_STRUCT_REGS ||
                        cins->call->ret_abi.size != ent->fn->ret_abi.size) {
                        cur = next;
                        continue;
                    }
                } else {
                    if (cins->call_ret_ptr != ZEUS_IR_NONE || cins->type != ent->fn->ret_type) {
                        cur = next;
                        continue;
                    }
                }
                /* Protect tail-call sites from inlining callees that contain non-tail calls
                 * (e.g. LTnum -> LTintfloat -> luaV_flttointeger, luaV_lessthan -> lessthanothers),
                 * preserving 100% frameless fast paths & zero-frame `b` tail calls! */
                bool is_tail_call_site = is_tail_call_in_fn(caller, cur, rep_map, rep_cap);
                if (is_tail_call_site && ent->has_non_tail_calls) {
                    cur = next;
                    continue;
                }
                /* Large computed-goto dispatch loops (has_indirect_br) cannot run SROA or
                 * disjoint-scope stack-slot coloring; skip inlining callees that add new
                 * stack allocas so recursive VM frames (e.g. QuickJS JS_CallInternal) stay compact. */
                if (caller->has_indirect_br && caller->block_count >= 64u && ent->adds_alloca) {
                    cur = next;
                    continue;
                }
                if (ent->is_tiny) {
                    if (tiny_inlined >= 512u || caller->inst_count > 32768u) {
                        cur = next;
                        continue;
                    }
                } else if (ent->is_small) {
                    uint32_t cap_insts = (ent->cost <= 36u) ? 24576u : 3072u;
                    uint32_t cap_sites = (ent->cost <= 36u) ? 48u : 24u;
                    if (med_inlined >= cap_sites || caller->inst_count > cap_insts) {
                        cur = next;
                        continue;
                    }
                    if (caller_is_small_wrapper && caller_ent->call_count >= 4u &&
                        ent->has_calls && ent->cost > 16u) {
                        cur = next;
                        continue;
                    }
                } else if (ent->is_single) {
                    if (med_inlined >= 12u || caller->inst_count > 2048u) {
                        cur = next;
                        continue;
                    }
                    /* Do NOT bloat tiny/small multi-called fast-path wrappers (e.g. sqlite3VdbeMemRelease)
                     * by inlining a large cold single-caller helper into them! */
                    if (caller_is_small_wrapper && ent->cost > 48u) {
                        cur = next;
                        continue;
                    }
                    /* Protect fast-path loop functions from inlining cold slow-path
                     * helpers with calls (e.g. zb_arena_alloc_aligned -> zb_arena_new_slab,
                     * pcache1Fetch -> pcache1FetchStage2)! */
                    if (ent->cost > 48u && ent->has_calls) {
                        if (!caller_stats_done) {
                            caller_stats_done = true;
                            for (uint32_t cb = 0u; cb < caller->block_count; cb++) {
                                for (uint32_t ci = caller->blocks[cb].first_inst; ci != ZEUS_IR_NONE;
                                     ci = caller->insts[ci].next_inst) {
                                    if (caller->insts[ci].op == IR_CALL) { caller_call_cnt++; }
                                }
                                uint32_t tl = caller->blocks[cb].last_inst;
                                if (tl != ZEUS_IR_NONE) {
                                    const ZeusIrInst *ti = &caller->insts[tl];
                                    if ((ti->op == IR_JMP && ti->a <= cb) ||
                                        (ti->op == IR_BR && (ti->b <= cb || ti->c <= cb))) {
                                        caller_has_loop = true;
                                    }
                                }
                            }
                        }
                        if (caller_has_loop && caller_call_cnt <= 4u) {
                            cur = next;
                            continue;
                        }
                    }
                } else if (ent->is_duo) {
                    if (med_inlined >= 6u || caller->inst_count > 1024u) {
                        cur = next;
                        continue;
                    }
                    if (caller_is_small_wrapper && ent->cost > 48u) {
                        cur = next;
                        continue;
                    }
                } else if (ent->is_sroa_cand) {
                    bool site_passes_alloca = (cins->call_ret_ptr != ZEUS_IR_NONE);
                    for (uint32_t ai = 0u; ai < cins->arg_count && !site_passes_alloca; ai++) {
                        uint32_t av = resolve_inline_rep(rep_map, rep_cap,
                                                         caller->arg_pool[cins->arg_start + ai]);
                        if (av < caller->inst_count && caller->insts[av].op == IR_ALLOCA) {
                            site_passes_alloca = true;
                        }
                    }
                    if (!site_passes_alloca || med_inlined >= 16u || caller->inst_count > 2048u) {
                        cur = next;
                        continue;
                    }
                    if (caller_is_small_wrapper && ent->cost > 64u) {
                        cur = next;
                        continue;
                    }
                } else {
                    if (med_inlined >= 6u || caller->inst_count > 512u) {
                        cur = next;
                        continue;
                    }
                }
                ZeusIrFunc *callee = ent->fn;
                if (callee->inst_count != ent->orig_inst_count) {
                    uint32_t rc = callee->is_static
                                      ? inline_candidate_cost(
                                            callee,
                                            ent->is_single ? INLINE_MAX_BLOCKS : 24u,
                                            INLINE_MAX_RETS,
                                            ent->is_single ? 520u : (ent->is_duo ? 140u : 112u),
                                            true,
                                            ent->is_single || ent->is_small || ent->is_duo || ent->is_sroa_cand)
                                      : inline_candidate_cost(callee, 16u, 8u, 48u, false, false);
                    if (rc == UINT32_MAX) {
                        cur = next;
                        continue;
                    }
                }
                uint32_t call_arg_start = cins->arg_start;
                uint32_t call_arg_count = cins->arg_count;
                bool types_ok = true;
                for (uint32_t i = 0u; i < call_arg_count; i++) {
                    uint32_t av = resolve_inline_rep(rep_map, rep_cap,
                                                     caller->arg_pool[call_arg_start + i]);
                    if (callee->param_abis[i].kind != ABI_SCALAR) {
                        if (av >= caller->inst_count || caller->insts[av].type != IR_PTR ||
                            cins->call == NULL || cins->call->arg_abis == NULL ||
                            cins->call->arg_abis[i].kind != callee->param_abis[i].kind ||
                            cins->call->arg_abis[i].size != callee->param_abis[i].size) {
                            types_ok = false;
                            break;
                        }
                    } else if (av >= caller->inst_count ||
                               caller->insts[av].type != callee->param_types[i]) {
                        types_ok = false;
                        break;
                    }
                }
                if (!types_ok) {
                    cur = next;
                    continue;
                }

                /* Clone callee (single-block fast path OR multi-block CFG splice!) */
                uint32_t *vmap = ZEUS_ARENA_ALLOC_ARRAY(&caller_ar, uint32_t, callee->inst_count);
                memset(vmap, 0xff, sizeof(uint32_t) * callee->inst_count);
                uint32_t ret_val = ZEUS_IR_NONE;
                uint32_t call_dst_ptr = is_struct_regs_call
                                            ? resolve_inline_rep(rep_map, rep_cap, cins->call_ret_ptr)
                                            : ZEUS_IR_NONE;

                if (callee->block_count == 1u) {
                    uint32_t direct_ret_alloca = is_struct_regs_call
                                                     ? find_single_ret_alloca(callee)
                                                     : ZEUS_IR_NONE;
                    for (uint32_t ci = callee->blocks[0].first_inst; ci != ZEUS_IR_NONE;
                         ci = callee->insts[ci].next_inst) {
                        const ZeusIrInst *src = &callee->insts[ci];
                        if (src->op == IR_ARG) {
                            uint32_t pidx = (uint32_t)src->imm_u64;
                            uint32_t av = resolve_inline_rep(rep_map, rep_cap,
                                                             caller->arg_pool[call_arg_start + pidx]);
                            if (pidx < callee->param_count &&
                                callee->param_abis[pidx].kind != ABI_SCALAR) {
                                uint32_t dst_slot = ZEUS_IR_NONE;
                                if (src->a != ZEUS_IR_NONE) {
                                    dst_slot = vmap[src->a];
                                } else {
                                    ZeusIrInst *pa = zeus_ir_alloc_inst(caller, IR_ALLOCA, IR_PTR);
                                    pa->imm_u64 = callee->param_abis[pidx].size;
                                    pa->a = callee->param_abis[pidx].align > 0u ? callee->param_abis[pidx].align : 8u;
                                    dst_slot = pa->id;
                                    zeus_ir_insert_before(caller, caller->blocks[0].first_inst, dst_slot);
                                }
                                emit_inline_struct_copy(caller, cur, dst_slot, av,
                                                        callee->param_abis[pidx].size);
                                vmap[ci] = dst_slot;
                            } else {
                                vmap[ci] = av;
                            }
                            continue;
                        }
                        if (ci == direct_ret_alloca) {
                            vmap[ci] = call_dst_ptr;
                            continue;
                        }
                        if (src->op == IR_RET) {
                            if (is_struct_regs_call) {
                                if (src->a != ZEUS_IR_NONE && vmap[src->a] != call_dst_ptr) {
                                    emit_inline_struct_copy(caller, cur, call_dst_ptr,
                                                            vmap[src->a], callee->ret_abi.size);
                                }
                            } else if (src->a != ZEUS_IR_NONE) {
                                ret_val = vmap[src->a];
                            }
                            continue;
                        }
                        ZeusIrInst *ni = zeus_ir_alloc_inst(caller, (ZeusIrOp)src->op, (ZeusIrType)src->type);
                        uint32_t new_id = ni->id;
                        ni->cmp = src->cmp;
                        ni->is_volatile = src->is_volatile;
                        if (src->op == IR_SYM_ADDR || src->op == IR_GLOBAL_ADDR || src->op == IR_TLS_ADDR || src->op == IR_CALL) {
                            ni->sym = src->sym;
                            ni->call = src->call;
                        } else {
                            ni->imm_u64 = src->imm_u64;
                            ni->imm_f64 = src->imm_f64;
                        }
                        ni->call_ret_ptr = ZEUS_IR_NONE;
                        if (src->op == IR_ALLOCA) {
                            ni->a = src->a;
                            zeus_ir_insert_before(caller, caller->blocks[0].first_inst, new_id);
                        } else {
                            if (src->op == IR_CALL) {
                                if (src->sym.ptr == NULL && src->a != ZEUS_IR_NONE) {
                                    ni->a = vmap[src->a];
                                }
                                if (src->arg_count > 0u) {
                                    uint32_t nstart = zeus_ir_alloc_arg_pool(caller, src->arg_count);
                                    for (uint32_t k = 0u; k < src->arg_count; k++) {
                                        caller->arg_pool[nstart + k] =
                                            vmap[callee->arg_pool[src->arg_start + k]];
                                    }
                                    caller->insts[new_id].arg_start = nstart;
                                    caller->insts[new_id].arg_count = src->arg_count;
                                }
                            } else if (src->op != IR_CONST_I && src->op != IR_CONST_F &&
                                       src->op != IR_SYM_ADDR && src->op != IR_GLOBAL_ADDR &&
                                       src->op != IR_TLS_ADDR && src->op != IR_TRAP &&
                                       src->op != IR_UNREACHABLE) {
                                if (src->a != ZEUS_IR_NONE) { ni->a = vmap[src->a]; }
                                if (src->b != ZEUS_IR_NONE) { ni->b = vmap[src->b]; }
                                if (src->c != ZEUS_IR_NONE) { ni->c = vmap[src->c]; }
                            }
                            zeus_ir_insert_before(caller, cur, new_id);
                        }
                        vmap[ci] = new_id;
                    }
                    if (ret_val != ZEUS_IR_NONE) {
                        if (cur >= rep_cap) {
                            uint32_t ncap = (caller->inst_count + 256u) * 2u;
                            uint32_t *nm = ZEUS_ARENA_NEW_ARRAY(&caller_ar, uint32_t, ncap);
                            for (uint32_t k = 0u; k < rep_cap; k++) { nm[k] = rep_map[k]; }
                            for (uint32_t k = rep_cap; k < ncap; k++) { nm[k] = ZEUS_IR_NONE; }
                            rep_map = nm;
                            rep_cap = ncap;
                        }
                        rep_map[cur] = ret_val;
                        has_reps = true;
                    }
                    zeus_ir_unlink_inst(caller, cur);
                    if (!caller_has_loop) {
                        for (uint32_t cb = 0u; cb < callee->block_count; cb++) {
                            uint32_t ctl = callee->blocks[cb].last_inst;
                            if (ctl != ZEUS_IR_NONE) {
                                const ZeusIrInst *cti = &callee->insts[ctl];
                                if ((cti->op == IR_JMP && cti->a <= cb) ||
                                    (cti->op == IR_BR && (cti->b <= cb || cti->c <= cb))) {
                                    caller_has_loop = true;
                                    break;
                                }
                            }
                        }
                    }
                    if (ent->is_tiny) { tiny_inlined++; } else { med_inlined++; }
                    inl_flags |= (uint8_t)(1u | ent->mem_flags);
                    round_any = true;
                    cur = next;
                } else {
                    /* Multi-block inlining: split caller block `b` after `cur` into `cont_bb` */
                    uint32_t cont_bb = zeus_ir_new_block(caller);
                    uint32_t mv = next;
                    while (mv != ZEUS_IR_NONE) {
                        uint32_t mv_next = caller->insts[mv].next_inst;
                        zeus_ir_unlink_inst(caller, mv);
                        zeus_ir_append_inst(caller, cont_bb, mv);
                        mv = mv_next;
                    }
                    /* Update PHI predecessors in cont_bb's successors from `b` -> `cont_bb` */
                    uint32_t clast = caller->blocks[cont_bb].last_inst;
                    if (clast != ZEUS_IR_NONE) {
                        const ZeusIrInst *cterm = &caller->insts[clast];
                        uint32_t total_s = 0u;
                        if (cterm->op == IR_JMP) { total_s = 1u; }
                        else if (cterm->op == IR_BR) { total_s = 2u; }
                        else if (cterm->op == IR_SWITCH) { total_s = 1u + cterm->arg_count; }
                        for (uint32_t s = 0u; s < total_s; s++) {
                            uint32_t sb = (cterm->op == IR_JMP) ? cterm->a
                                          : (cterm->op == IR_BR
                                                 ? (s == 0u ? cterm->b : cterm->c)
                                                 : (s == 0u ? cterm->b
                                                            : caller->arg_pool[cterm->arg_start + s - 1u]));
                            for (uint32_t p = caller->blocks[sb].first_inst; p != ZEUS_IR_NONE;
                                 p = caller->insts[p].next_inst) {
                                ZeusIrInst *phi = &caller->insts[p];
                                if (phi->op != IR_PHI) { break; }
                                for (uint32_t k = 0u; k < phi->arg_count; k += 2u) {
                                    if (caller->arg_pool[phi->arg_start + k] == b) {
                                        caller->arg_pool[phi->arg_start + k] = cont_bb;
                                    }
                                }
                            }
                        }
                    }

                    /* Allocate caller blocks for callee blocks 1..N-1 (callee bb0 appends into `b`) */
                    ZEUS_ASSERT(callee->block_count <= INLINE_MAX_BLOCKS);
                    uint32_t bmap[INLINE_MAX_BLOCKS];
                    bmap[0] = b;
                    for (uint32_t cb = 1u; cb < callee->block_count; cb++) {
                        bmap[cb] = zeus_ir_new_block(caller);
                    }

                    /* Pass A: allocate all non-ARG/non-RET instructions so forward refs & PHIs resolve */
                    for (uint32_t cb = 0u; cb < callee->block_count; cb++) {
                        for (uint32_t ci = callee->blocks[cb].first_inst; ci != ZEUS_IR_NONE;
                             ci = callee->insts[ci].next_inst) {
                            const ZeusIrInst *src = &callee->insts[ci];
                            if (src->op == IR_ARG) {
                                uint32_t pidx = (uint32_t)src->imm_u64;
                                uint32_t av = resolve_inline_rep(rep_map, rep_cap,
                                                                 caller->arg_pool[call_arg_start + pidx]);
                                if (pidx < callee->param_count &&
                                    callee->param_abis[pidx].kind != ABI_SCALAR) {
                                    uint32_t dst_slot = ZEUS_IR_NONE;
                                    if (src->a != ZEUS_IR_NONE) {
                                        dst_slot = vmap[src->a];
                                    } else {
                                        ZeusIrInst *pa = zeus_ir_alloc_inst(caller, IR_ALLOCA, IR_PTR);
                                        pa->imm_u64 = callee->param_abis[pidx].size;
                                        pa->a = callee->param_abis[pidx].align > 0u ? callee->param_abis[pidx].align : 8u;
                                        dst_slot = pa->id;
                                        zeus_ir_insert_before(caller, caller->blocks[0].first_inst, dst_slot);
                                    }
                                    emit_inline_struct_copy(caller, cur, dst_slot, av,
                                                            callee->param_abis[pidx].size);
                                    vmap[ci] = dst_slot;
                                } else {
                                    vmap[ci] = av;
                                }
                                continue;
                            }
                            if (src->op == IR_RET) { continue; }
                            ZeusIrInst *ni = zeus_ir_alloc_inst(caller, (ZeusIrOp)src->op, (ZeusIrType)src->type);
                            uint32_t new_id = ni->id;
                            ni->cmp = src->cmp;
                            ni->is_volatile = src->is_volatile;
                            if (src->op == IR_SYM_ADDR || src->op == IR_GLOBAL_ADDR || src->op == IR_TLS_ADDR || src->op == IR_CALL) {
                                ni->sym = src->sym;
                                ni->call = src->call;
                            } else if (src->op == IR_TRAP) {
                                if (src->cmp == 1u && callee->trap_infos != NULL &&
                                    src->arg_start < callee->trap_info_count) {
                                    uint32_t tidx = inline_copy_trap_info(
                                        caller, &callee->trap_infos[src->arg_start]);
                                    if (tidx != UINT32_MAX) {
                                        ni->cmp = 1u;
                                        ni->arg_start = tidx;
                                    } else {
                                        ni->cmp = 0u;
                                    }
                                } else {
                                    ni->cmp = 0u;
                                }
                            } else {
                                ni->imm_u64 = src->imm_u64;
                                ni->imm_f64 = src->imm_f64;
                            }
                            ni->call_ret_ptr = ZEUS_IR_NONE;
                            if (src->op == IR_ALLOCA) {
                                ni->a = src->a;
                                zeus_ir_insert_before(caller, caller->blocks[0].first_inst, new_id);
                            } else if (cb == 0u) {
                                zeus_ir_insert_before(caller, cur, new_id);
                            } else {
                                zeus_ir_append_inst(caller, bmap[cb], new_id);
                            }
                            vmap[ci] = new_id;
                        }
                    }

                    /* Pass B: remap all operands, block targets, PHIs, and convert IR_RET -> IR_JMP cont_bb */
                    uint32_t ret_bbs[INLINE_MAX_RETS];
                    uint32_t ret_vals[INLINE_MAX_RETS];
                    uint32_t ret_cnt = 0u;
                    for (uint32_t cb = 0u; cb < callee->block_count; cb++) {
                        for (uint32_t ci = callee->blocks[cb].first_inst; ci != ZEUS_IR_NONE;
                             ci = callee->insts[ci].next_inst) {
                            const ZeusIrInst *src = &callee->insts[ci];
                            if (src->op == IR_ARG || src->op == IR_ALLOCA) { continue; }
                            if (src->op == IR_RET) {
                                ZeusIrInst *jmp = zeus_ir_alloc_inst(caller, IR_JMP, IR_VOID);
                                jmp->a = cont_bb;
                                uint32_t jid = jmp->id;
                                if (cb == 0u) { zeus_ir_insert_before(caller, cur, jid); }
                                else { zeus_ir_append_inst(caller, bmap[cb], jid); }
                                ZEUS_ASSERT(ret_cnt < INLINE_MAX_RETS);
                                ret_bbs[ret_cnt] = bmap[cb];
                                ret_vals[ret_cnt] = (src->a != ZEUS_IR_NONE) ? vmap[src->a] : ZEUS_IR_NONE;
                                ret_cnt++;
                                continue;
                            }
                            uint32_t new_id = vmap[ci];
                            if (src->op == IR_JMP) {
                                caller->insts[new_id].a = bmap[src->a];
                            } else if (src->op == IR_BR) {
                                caller->insts[new_id].a = vmap[src->a];
                                caller->insts[new_id].b = bmap[src->b];
                                caller->insts[new_id].c = bmap[src->c];
                            } else if (src->op == IR_PHI) {
                                uint32_t nstart = zeus_ir_alloc_arg_pool(caller, src->arg_count);
                                for (uint32_t k = 0u; k < src->arg_count; k += 2u) {
                                    uint32_t pb = callee->arg_pool[src->arg_start + k];
                                    uint32_t pv = callee->arg_pool[src->arg_start + k + 1u];
                                    caller->arg_pool[nstart + k] = bmap[pb];
                                    caller->arg_pool[nstart + k + 1u] = vmap[pv];
                                }
                                caller->insts[new_id].arg_start = nstart;
                                caller->insts[new_id].arg_count = src->arg_count;
                            } else if (src->op == IR_CALL) {
                                if (src->sym.ptr == NULL && src->a != ZEUS_IR_NONE) {
                                    caller->insts[new_id].a = vmap[src->a];
                                }
                                if (src->arg_count > 0u) {
                                    uint32_t nstart = zeus_ir_alloc_arg_pool(caller, src->arg_count);
                                    for (uint32_t k = 0u; k < src->arg_count; k++) {
                                        caller->arg_pool[nstart + k] =
                                            vmap[callee->arg_pool[src->arg_start + k]];
                                    }
                                    caller->insts[new_id].arg_start = nstart;
                                    caller->insts[new_id].arg_count = src->arg_count;
                                }
                            } else if (src->op != IR_CONST_I && src->op != IR_CONST_F &&
                                       src->op != IR_SYM_ADDR && src->op != IR_GLOBAL_ADDR &&
                                       src->op != IR_TLS_ADDR && src->op != IR_TRAP &&
                                       src->op != IR_UNREACHABLE) {
                                if (src->a != ZEUS_IR_NONE) { caller->insts[new_id].a = vmap[src->a]; }
                                if (src->b != ZEUS_IR_NONE) { caller->insts[new_id].b = vmap[src->b]; }
                                if (src->c != ZEUS_IR_NONE) { caller->insts[new_id].c = vmap[src->c]; }
                            }
                        }
                    }

                    if (callee->ret_type != IR_VOID && ret_cnt > 0u) {
                        if (is_struct_regs_call) {
                            for (uint32_t ri = 0u; ri < ret_cnt; ri++) {
                                uint32_t rb = ret_bbs[ri];
                                uint32_t rlast = caller->blocks[rb].last_inst;
                                if (ret_vals[ri] != ZEUS_IR_NONE && ret_vals[ri] != call_dst_ptr) {
                                    emit_inline_struct_copy(caller, rlast, call_dst_ptr,
                                                            ret_vals[ri], callee->ret_abi.size);
                                }
                            }
                        } else if (ret_cnt == 1u) {
                            ret_val = ret_vals[0];
                        } else {
                            ZeusIrInst *rphi = zeus_ir_alloc_inst(caller, IR_PHI, callee->ret_type);
                            uint32_t rphi_id = rphi->id;
                            uint32_t nstart = zeus_ir_alloc_arg_pool(caller, ret_cnt * 2u);
                            for (uint32_t ri = 0u; ri < ret_cnt; ri++) {
                                caller->arg_pool[nstart + ri * 2u] = ret_bbs[ri];
                                caller->arg_pool[nstart + ri * 2u + 1u] = ret_vals[ri];
                            }
                            caller->insts[rphi_id].arg_start = nstart;
                            caller->insts[rphi_id].arg_count = ret_cnt * 2u;
                            zeus_ir_insert_before(caller, caller->blocks[cont_bb].first_inst, rphi_id);
                            ret_val = rphi_id;
                        }
                    }
                    if (ret_val != ZEUS_IR_NONE) {
                        if (cur >= rep_cap) {
                            uint32_t ncap = (caller->inst_count + 256u) * 2u;
                            uint32_t *nm = ZEUS_ARENA_NEW_ARRAY(&caller_ar, uint32_t, ncap);
                            for (uint32_t k = 0u; k < rep_cap; k++) { nm[k] = rep_map[k]; }
                            for (uint32_t k = rep_cap; k < ncap; k++) { nm[k] = ZEUS_IR_NONE; }
                            rep_map = nm;
                            rep_cap = ncap;
                        }
                        rep_map[cur] = ret_val;
                        has_reps = true;
                    }
                    zeus_ir_unlink_inst(caller, cur);
                    if (!caller_has_loop) {
                        for (uint32_t cb = 0u; cb < callee->block_count; cb++) {
                            uint32_t ctl = callee->blocks[cb].last_inst;
                            if (ctl != ZEUS_IR_NONE) {
                                const ZeusIrInst *cti = &callee->insts[ctl];
                                if ((cti->op == IR_JMP && cti->a <= cb) ||
                                    (cti->op == IR_BR && (cti->b <= cb || cti->c <= cb))) {
                                    caller_has_loop = true;
                                    break;
                                }
                            }
                        }
                    }
                    if (ent->is_tiny) { tiny_inlined++; } else { med_inlined++; }
                    inl_flags |= (uint8_t)(1u | 2u | ent->mem_flags);
                    round_any = true;
                    break; /* Remaining instructions moved to cont_bb, visited by outer loop */
                }
            }
        }

        if (tiny_inlined + med_inlined > 0u) {
            ever_inlined[fn_idx] |= inl_flags;
            cur_round[fn_idx] = 1u;
            if (has_reps) {
                if (caller->inst_count > rep_cap) {
                    uint32_t *nm = ZEUS_ARENA_ALLOC_ARRAY(&caller_ar, uint32_t, caller->inst_count);
                    if (rep_cap > 0u) { memcpy(nm, rep_map, sizeof(uint32_t) * rep_cap); }
                    memset(nm + rep_cap, 0xff, sizeof(uint32_t) * (caller->inst_count - rep_cap));
                    rep_map = nm;
                }
                zeus_opt_apply_replacements(caller, rep_map);
            }
            if (verify_each && !zeus_ir_verify_func(caller, diags)) {
                zeus_arena_free(&caller_ar);
                *out_verify_failed = true;
                return false;
            }
        }
        }
        if (!round_any) { break; }
        any_inlined_ever = true;
        uint8_t *tmp_r = prev_round;
        prev_round = cur_round;
        cur_round = tmp_r;
    }

    zeus_arena_free(&caller_ar);
    return any_inlined_ever;
}

/* =========================================================================
 * Pass 7b: General 1-Level Recursive Self-Inlining (-O2)
 * =========================================================================
 * For tiny pure/leaf-like self-recursive functions (<= 4 blocks, <= 16 ops,
 * 1..2 direct self-calls, 0 other calls, no alloca/switch/varargs), snapshots
 * the function once and performs 1 level of self-inlining before tail-recursion
 * elimination, shrinking recursive call overhead on divide-and-conquer code. */
bool zeus_opt_pass_self_inline(ZeusIrFunc *fn, ZeusArena *ar) {
    if (fn == NULL || !fn->is_defined || fn->is_variadic || fn->is_weak ||
        fn->has_indirect_br || fn->has_dyn_alloca || fn->name.ptr == NULL ||
        fn->block_count == 0u || fn->block_count > 4u || fn->inst_count > 64u ||
        fn->ret_abi.kind != ABI_SCALAR) {
        return false;
    }
    for (uint32_t i = 0u; i < fn->param_count; i++) {
        if (fn->param_abis[i].kind != ABI_SCALAR) { return false; }
    }

    uint32_t self_calls[2];
    uint32_t self_call_cnt = 0u;
    uint32_t non_tail_cnt = 0u;
    uint32_t op_cnt = 0u;
    uint32_t ret_cnt = 0u;
    for (uint32_t b = 0u; b < fn->block_count; b++) {
        if (fn->blocks[b].first_inst == ZEUS_IR_NONE) { return false; }
        for (uint32_t c = fn->blocks[b].first_inst; c != ZEUS_IR_NONE;
             c = fn->insts[c].next_inst) {
            const ZeusIrInst *ins = &fn->insts[c];
            switch (ins->op) {
                case IR_ARG:
                case IR_NOP:
                case IR_COPY:
                case IR_CONST_I:
                case IR_CONST_F:
                case IR_PTRTOINT:
                case IR_INTTOPTR:
                    break;
                case IR_RET:
                    ret_cnt++;
                    break;
                case IR_PHI:
                    if (b == 0u) { return false; }
                    op_cnt++;
                    break;
                case IR_JMP:
                    if (ins->a == 0u) { return false; }
                    break;
                case IR_BR:
                    if (ins->b == 0u || ins->c == 0u) { return false; }
                    op_cnt++;
                    break;
                case IR_CALL:
                    if (ins->call_ret_ptr != ZEUS_IR_NONE || ins->sym.ptr != fn->name.ptr ||
                        ins->arg_count != fn->param_count || self_call_cnt >= 2u) {
                        return false;
                    }
                    self_calls[self_call_cnt++] = c;
                    if (!is_tail_call_in_fn(fn, c, NULL, 0u)) { non_tail_cnt++; }
                    op_cnt += 2u;
                    break;
                case IR_ALLOCA:
                case IR_DYN_ALLOCA:
                case IR_VA_START:
                case IR_VA_ARG:
                case IR_FRAME_ADDR:
                case IR_SRET_PTR:
                case IR_SWITCH:
                case IR_INDIRECT_BR:
                case IR_UNREACHABLE:
                case IR_TRAP:
                    return false;
                default:
                    op_cnt++;
                    break;
            }
            if (op_cnt > 16u) { return false; }
        }
    }
    /* Skip if no self-calls or if solely tail-recursive (tail_rec turns that into a loop!) */
    if (self_call_cnt == 0u || non_tail_cnt == 0u || ret_cnt == 0u || ret_cnt > 4u) {
        return false;
    }

    /* Snapshot fn's original CFG/insts/arg_pool BEFORE mutating fn */
    uint32_t snap_nb = fn->block_count;
    uint32_t snap_ni = fn->inst_count;
    uint32_t snap_na = fn->arg_pool_count;
    ZeusIrBlock *snap_blocks = ZEUS_ARENA_ALLOC_ARRAY(ar, ZeusIrBlock, snap_nb);
    ZeusIrInst *snap_insts = ZEUS_ARENA_ALLOC_ARRAY(ar, ZeusIrInst, snap_ni);
    uint32_t *snap_args = (snap_na > 0u) ? ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, snap_na) : NULL;
    memcpy(snap_blocks, fn->blocks, sizeof(ZeusIrBlock) * snap_nb);
    memcpy(snap_insts, fn->insts, sizeof(ZeusIrInst) * snap_ni);
    if (snap_na > 0u) { memcpy(snap_args, fn->arg_pool, sizeof(uint32_t) * snap_na); }

    uint32_t *vmap = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, snap_ni);
    uint32_t max_rounds = (op_cnt <= 10u && self_call_cnt <= 2u && ret_cnt <= 2u) ? 2u : 1u;
    uint32_t round_calls[4];
    uint32_t round_call_cnt = self_call_cnt;
    for (uint32_t si = 0u; si < self_call_cnt; si++) { round_calls[si] = self_calls[si]; }

    for (uint32_t round = 0u; round < max_rounds && round_call_cnt > 0u; round++) {
        uint32_t round_ni = fn->inst_count;
        uint32_t *rep_map = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, round_ni);
        memset(rep_map, 0xff, sizeof(uint32_t) * round_ni);
        bool has_reps = false;
        uint32_t next_calls[4];
        uint32_t next_call_cnt = 0u;

        for (uint32_t si = 0u; si < round_call_cnt; si++) {
            uint32_t cur = round_calls[si];
            if (cur >= fn->inst_count || fn->insts[cur].block_id == ZEUS_IR_NONE) { continue; }
            uint32_t b = fn->insts[cur].block_id;
            uint32_t next = fn->insts[cur].next_inst;
            uint32_t call_arg_start = fn->insts[cur].arg_start;

            /* Copy call args before arg_pool reallocs */
            uint32_t cargs[16];
            uint32_t carg_cnt = fn->insts[cur].arg_count;
            if (carg_cnt > 16u) { continue; }
            for (uint32_t k = 0u; k < carg_cnt; k++) {
                uint32_t av = fn->arg_pool[call_arg_start + k];
                if (av < round_ni && rep_map[av] != ZEUS_IR_NONE) { av = rep_map[av]; }
                cargs[k] = av;
            }

            /* Split block `b` after `cur` into `cont_bb` */
            uint32_t cont_bb = zeus_ir_new_block(fn);
            uint32_t mv = next;
            while (mv != ZEUS_IR_NONE) {
                uint32_t mv_next = fn->insts[mv].next_inst;
                zeus_ir_unlink_inst(fn, mv);
                zeus_ir_append_inst(fn, cont_bb, mv);
                mv = mv_next;
            }
            uint32_t clast = fn->blocks[cont_bb].last_inst;
            if (clast != ZEUS_IR_NONE) {
                const ZeusIrInst *cterm = &fn->insts[clast];
                uint32_t total_s = (cterm->op == IR_JMP) ? 1u
                                 : ((cterm->op == IR_BR) ? 2u
                                 : ((cterm->op == IR_SWITCH) ? (1u + cterm->arg_count) : 0u));
                for (uint32_t s = 0u; s < total_s; s++) {
                    uint32_t sb = (cterm->op == IR_JMP) ? cterm->a
                                  : (cterm->op == IR_BR
                                         ? (s == 0u ? cterm->b : cterm->c)
                                         : (s == 0u ? cterm->b
                                                    : fn->arg_pool[cterm->arg_start + s - 1u]));
                    for (uint32_t p = fn->blocks[sb].first_inst; p != ZEUS_IR_NONE;
                         p = fn->insts[p].next_inst) {
                        ZeusIrInst *phi = &fn->insts[p];
                        if (phi->op != IR_PHI) { break; }
                        for (uint32_t k = 0u; k < phi->arg_count; k += 2u) {
                            if (fn->arg_pool[phi->arg_start + k] == b) {
                                fn->arg_pool[phi->arg_start + k] = cont_bb;
                            }
                        }
                    }
                }
            }

            uint32_t bmap[4];
            bmap[0] = b;
            for (uint32_t cb = 1u; cb < snap_nb; cb++) {
                bmap[cb] = zeus_ir_new_block(fn);
            }

            /* Pass A: clone instructions from snapshot */
            for (uint32_t cb = 0u; cb < snap_nb; cb++) {
                for (uint32_t ci = snap_blocks[cb].first_inst; ci != ZEUS_IR_NONE;
                     ci = snap_insts[ci].next_inst) {
                    const ZeusIrInst *src = &snap_insts[ci];
                    if (src->op == IR_ARG) {
                        vmap[ci] = cargs[src->imm_u64];
                        continue;
                    }
                    if (src->op == IR_RET) { continue; }
                    ZeusIrInst *ni = zeus_ir_alloc_inst(fn, (ZeusIrOp)src->op, (ZeusIrType)src->type);
                    uint32_t new_id = ni->id;
                    ni->cmp = src->cmp;
                    ni->is_volatile = src->is_volatile;
                    if (src->op == IR_SYM_ADDR || src->op == IR_GLOBAL_ADDR ||
                        src->op == IR_TLS_ADDR || src->op == IR_CALL) {
                        ni->sym = src->sym;
                        ni->call = src->call;
                        if (src->op == IR_CALL && next_call_cnt < 4u) {
                            next_calls[next_call_cnt++] = new_id;
                        }
                    } else {
                        ni->imm_u64 = src->imm_u64;
                        ni->imm_f64 = src->imm_f64;
                    }
                    ni->call_ret_ptr = ZEUS_IR_NONE;
                    if (cb == 0u) { zeus_ir_insert_before(fn, cur, new_id); }
                    else { zeus_ir_append_inst(fn, bmap[cb], new_id); }
                    vmap[ci] = new_id;
                }
            }

            /* Pass B: remap operands, targets, PHIs, and convert IR_RET -> IR_JMP cont_bb */
            uint32_t ret_bbs[4];
            uint32_t ret_vals[4];
            uint32_t rcnt = 0u;
            for (uint32_t cb = 0u; cb < snap_nb; cb++) {
                for (uint32_t ci = snap_blocks[cb].first_inst; ci != ZEUS_IR_NONE;
                     ci = snap_insts[ci].next_inst) {
                    const ZeusIrInst *src = &snap_insts[ci];
                    if (src->op == IR_ARG) { continue; }
                    if (src->op == IR_RET) {
                        ZeusIrInst *jmp = zeus_ir_alloc_inst(fn, IR_JMP, IR_VOID);
                        jmp->a = cont_bb;
                        uint32_t jid = jmp->id;
                        if (cb == 0u) { zeus_ir_insert_before(fn, cur, jid); }
                        else { zeus_ir_append_inst(fn, bmap[cb], jid); }
                        ret_bbs[rcnt] = bmap[cb];
                        ret_vals[rcnt] = (src->a != ZEUS_IR_NONE) ? vmap[src->a] : ZEUS_IR_NONE;
                        rcnt++;
                        continue;
                    }
                    uint32_t new_id = vmap[ci];
                    if (src->op == IR_JMP) {
                        fn->insts[new_id].a = bmap[src->a];
                    } else if (src->op == IR_BR) {
                        fn->insts[new_id].a = vmap[src->a];
                        fn->insts[new_id].b = bmap[src->b];
                        fn->insts[new_id].c = bmap[src->c];
                    } else if (src->op == IR_PHI) {
                        uint32_t nstart = zeus_ir_alloc_arg_pool(fn, src->arg_count);
                        for (uint32_t k = 0u; k < src->arg_count; k += 2u) {
                            uint32_t pb = snap_args[src->arg_start + k];
                            uint32_t pv = snap_args[src->arg_start + k + 1u];
                            fn->arg_pool[nstart + k] = bmap[pb];
                            fn->arg_pool[nstart + k + 1u] = vmap[pv];
                        }
                        fn->insts[new_id].arg_start = nstart;
                        fn->insts[new_id].arg_count = src->arg_count;
                    } else if (src->op == IR_CALL) {
                        if (src->arg_count > 0u) {
                            uint32_t nstart = zeus_ir_alloc_arg_pool(fn, src->arg_count);
                            for (uint32_t k = 0u; k < src->arg_count; k++) {
                                fn->arg_pool[nstart + k] = vmap[snap_args[src->arg_start + k]];
                            }
                            fn->insts[new_id].arg_start = nstart;
                            fn->insts[new_id].arg_count = src->arg_count;
                        }
                    } else if (src->op != IR_CONST_I && src->op != IR_CONST_F &&
                               src->op != IR_SYM_ADDR && src->op != IR_GLOBAL_ADDR &&
                               src->op != IR_TLS_ADDR) {
                        if (src->a != ZEUS_IR_NONE) { fn->insts[new_id].a = vmap[src->a]; }
                        if (src->b != ZEUS_IR_NONE) { fn->insts[new_id].b = vmap[src->b]; }
                        if (src->c != ZEUS_IR_NONE) { fn->insts[new_id].c = vmap[src->c]; }
                    }
                }
            }

            uint32_t ret_val = ZEUS_IR_NONE;
            if (fn->ret_type != IR_VOID && rcnt > 0u) {
                if (rcnt == 1u) {
                    ret_val = ret_vals[0];
                } else {
                    ZeusIrInst *rphi = zeus_ir_alloc_inst(fn, IR_PHI, fn->ret_type);
                    uint32_t rphi_id = rphi->id;
                    uint32_t nstart = zeus_ir_alloc_arg_pool(fn, rcnt * 2u);
                    for (uint32_t ri = 0u; ri < rcnt; ri++) {
                        fn->arg_pool[nstart + ri * 2u] = ret_bbs[ri];
                        fn->arg_pool[nstart + ri * 2u + 1u] = ret_vals[ri];
                    }
                    fn->insts[rphi_id].arg_start = nstart;
                    fn->insts[rphi_id].arg_count = rcnt * 2u;
                    zeus_ir_insert_before(fn, fn->blocks[cont_bb].first_inst, rphi_id);
                    ret_val = rphi_id;
                }
            }
            if (ret_val != ZEUS_IR_NONE) {
                rep_map[cur] = ret_val;
                has_reps = true;
            }
            zeus_ir_unlink_inst(fn, cur);
        }

        if (has_reps) {
            uint32_t *full_rep = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, fn->inst_count);
            memset(full_rep, 0xff, sizeof(uint32_t) * fn->inst_count);
            memcpy(full_rep, rep_map, sizeof(uint32_t) * round_ni);
            zeus_opt_apply_replacements(fn, full_rep);
        }
        round_call_cnt = next_call_cnt;
        for (uint32_t si = 0u; si < next_call_cnt; si++) { round_calls[si] = next_calls[si]; }
    }
    return true;
}

/* =========================================================================
 * Pass 11: Dead Internal (static) Function & Global Elimination (LTO / -O2)
 * ========================================================================= */

/* =========================================================================
 * Pass 10b: Intra-TU Interprocedural Constant Propagation (IPCP, -O2)
 *
 * For internal (`is_static`) non-address-taken, non-variadic functions whose
 * call sites all pass the exact same compile-time scalar constant for parameter
 * `p` (ignoring self-recursive passthroughs `arg(p)`), replaces uses of
 * `IR_ARG(p)` inside the callee with that constant — unlocking constant-bound
 * unrolling, exact power-of-2 `fdiv -> fmul`, and dead branch pruning!
 * ========================================================================= */

#define IPCP_MAX_PARAMS 16u

bool zeus_opt_pass_ipcp(ZeusIrModule *mod, ZeusArena *ar) {
    if (mod == NULL || mod->func_count < 2u) { return false; }

    uint32_t nf = 0u;
    for (ZeusIrFunc *f = mod->funcs; f != NULL; f = f->next) { nf++; }
    if (nf < 2u) { return false; }

    ZeusIrFunc **farr = ZEUS_ARENA_NEW_ARRAY(ar, ZeusIrFunc *, nf);
    uint8_t *elig = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, nf);
    /* state: 0=unseen, 1=constant, 2=varying */
    uint8_t *pstate = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, (size_t)nf * IPCP_MAX_PARAMS);
    uint64_t *pbits = ZEUS_ARENA_NEW_ARRAY(ar, uint64_t, (size_t)nf * IPCP_MAX_PARAMS);
    double *pf64 = ZEUS_ARENA_NEW_ARRAY(ar, double, (size_t)nf * IPCP_MAX_PARAMS);
    uint32_t *arg_inst = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, (size_t)nf * IPCP_MAX_PARAMS);
    memset(arg_inst, 0xff, sizeof(uint32_t) * (size_t)nf * IPCP_MAX_PARAMS);

    uint32_t ht_cap = 16u;
    while (ht_cap < nf * 2u) { ht_cap *= 2u; }
    uint32_t ht_mask = ht_cap - 1u;
    uint32_t *ht = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, ht_cap);

    uint32_t idx = 0u;
    uint32_t elig_cnt = 0u;
    for (ZeusIrFunc *f = mod->funcs; f != NULL; f = f->next, idx++) {
        farr[idx] = f;
        if (!f->is_static || !f->is_defined || f->is_variadic || f->is_constructor ||
            f->is_destructor || f->wasm_export_name.ptr != NULL ||
            f->name.ptr == NULL || f->block_count == 0u ||
            f->param_count == 0u || f->param_count > IPCP_MAX_PARAMS) {
            continue;
        }
        bool has_scalar_const_param = false;
        for (uint32_t p = 0u; p < f->param_count; p++) {
            ZeusIrType pt = f->param_types[p];
            if (f->param_abis != NULL && f->param_abis[p].kind != ABI_SCALAR) {
                pstate[(size_t)idx * IPCP_MAX_PARAMS + p] = 2u;
                continue;
            }
            if (pt != IR_I8 && pt != IR_I16 && pt != IR_I32 && pt != IR_I64 &&
                pt != IR_F32 && pt != IR_F64) {
                pstate[(size_t)idx * IPCP_MAX_PARAMS + p] = 2u;
                continue;
            }
            has_scalar_const_param = true;
        }
        if (!has_scalar_const_param) { continue; }
        /* Locate entry-block IR_ARG instructions for each parameter */
        for (uint32_t cur = f->blocks[0].first_inst; cur != ZEUS_IR_NONE;
             cur = f->insts[cur].next_inst) {
            const ZeusIrInst *ins = &f->insts[cur];
            if (ins->op == IR_ARG && ins->imm_u64 < f->param_count) {
                arg_inst[(size_t)idx * IPCP_MAX_PARAMS + (uint32_t)ins->imm_u64] = cur;
            }
        }
        elig[idx] = 1u;
        elig_cnt++;
        uint32_t slot = inline_ptr_hash(f->name.ptr) & ht_mask;
        while (ht[slot] != 0u) { slot = (slot + 1u) & ht_mask; }
        ht[slot] = idx + 1u;
    }
    if (elig_cnt == 0u) { return false; }

    /* Disqualify any static function whose address is taken in global initializers */
    for (ZeusIrData *d = mod->globals; d != NULL; d = d->next) {
        for (ZeusIrDataReloc *r = d->relocs; r != NULL; r = r->next) {
            if (r->sym.ptr == NULL) { continue; }
            uint32_t slot = inline_ptr_hash(r->sym.ptr) & ht_mask;
            while (ht[slot] != 0u) {
                uint32_t i = ht[slot] - 1u;
                if (farr[i]->name.ptr == r->sym.ptr) { elig[i] = 0u; break; }
                slot = (slot + 1u) & ht_mask;
            }
        }
    }

    /* Scan all call sites and address-taking instructions in all defined functions */
    for (uint32_t fi = 0u; fi < nf; fi++) {
        const ZeusIrFunc *caller = farr[fi];
        if (!caller->is_defined) { continue; }
        for (uint32_t b = 0u; b < caller->block_count; b++) {
            for (uint32_t cur = caller->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                 cur = caller->insts[cur].next_inst) {
                const ZeusIrInst *ins = &caller->insts[cur];
                if (ins->sym.ptr == NULL) { continue; }
                if (ins->op == IR_SYM_ADDR || ins->op == IR_GLOBAL_ADDR || ins->op == IR_TLS_ADDR) {
                    uint32_t slot = inline_ptr_hash(ins->sym.ptr) & ht_mask;
                    while (ht[slot] != 0u) {
                        uint32_t ci = ht[slot] - 1u;
                        if (farr[ci]->name.ptr == ins->sym.ptr) { elig[ci] = 0u; break; }
                        slot = (slot + 1u) & ht_mask;
                    }
                    continue;
                }
                if (ins->op != IR_CALL) { continue; }
                uint32_t slot = inline_ptr_hash(ins->sym.ptr) & ht_mask;
                uint32_t ci = ZEUS_IR_NONE;
                while (ht[slot] != 0u) {
                    uint32_t cand = ht[slot] - 1u;
                    if (farr[cand]->name.ptr == ins->sym.ptr) { ci = cand; break; }
                    slot = (slot + 1u) & ht_mask;
                }
                if (ci == ZEUS_IR_NONE || !elig[ci]) { continue; }
                const ZeusIrFunc *callee = farr[ci];
                if (ins->arg_count != callee->param_count) {
                    elig[ci] = 0u;
                    continue;
                }
                for (uint32_t p = 0u; p < callee->param_count; p++) {
                    size_t k = (size_t)ci * IPCP_MAX_PARAMS + p;
                    if (pstate[k] == 2u) { continue; }
                    uint32_t av = caller->arg_pool[ins->arg_start + p];
                    if (av >= caller->inst_count) { pstate[k] = 2u; continue; }
                    /* Self-recursive passthrough of parameter p keeps constantness */
                    if (caller == callee && av == arg_inst[k]) { continue; }
                    const ZeusIrInst *ains = &caller->insts[av];
                    ZeusIrType pt = callee->param_types[p];
                    bool is_fp = (pt == IR_F32 || pt == IR_F64);
                    if ((!is_fp && ains->op == IR_CONST_I && ains->type == pt) ||
                        (is_fp && ains->op == IR_CONST_F && ains->type == pt)) {
                        if (pstate[k] == 0u) {
                            pstate[k] = 1u;
                            pbits[k] = ains->imm_u64;
                            pf64[k] = ains->imm_f64;
                        } else if (pbits[k] != ains->imm_u64) {
                            pstate[k] = 2u;
                        }
                    } else {
                        pstate[k] = 2u;
                    }
                }
            }
        }
    }

    bool any_changed = false;
    for (uint32_t ci = 0u; ci < nf; ci++) {
        if (!elig[ci]) { continue; }
        ZeusIrFunc *fn = farr[ci];
        bool fn_has_prop = false;
        for (uint32_t p = 0u; p < fn->param_count; p++) {
            size_t k = (size_t)ci * IPCP_MAX_PARAMS + p;
            if (pstate[k] == 1u && arg_inst[k] != ZEUS_IR_NONE) {
                fn_has_prop = true;
                break;
            }
        }
        if (!fn_has_prop) { continue; }
        uint32_t orig_n = fn->inst_count;
        uint32_t *rep = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, orig_n + fn->param_count + 4u);
        memset(rep, 0xff, sizeof(uint32_t) * (orig_n + fn->param_count + 4u));
        bool fn_changed = false;
        for (uint32_t p = 0u; p < fn->param_count; p++) {
            size_t k = (size_t)ci * IPCP_MAX_PARAMS + p;
            uint32_t aid = arg_inst[k];
            if (pstate[k] != 1u || aid == ZEUS_IR_NONE || aid >= orig_n) { continue; }
            ZeusIrType pt = fn->param_types[p];
            bool is_fp = (pt == IR_F32 || pt == IR_F64);
            ZeusIrInst *c = zeus_ir_alloc_inst(fn, is_fp ? IR_CONST_F : IR_CONST_I, pt);
            c->imm_u64 = pbits[k];
            c->imm_f64 = pf64[k];
            uint32_t cid = c->id;
            uint32_t next_after_arg = fn->insts[aid].next_inst;
            if (next_after_arg != ZEUS_IR_NONE) {
                zeus_ir_insert_before(fn, next_after_arg, cid);
            } else {
                zeus_ir_append_inst(fn, 0u, cid);
            }
            rep[aid] = cid;
            fn_changed = true;
        }
        if (fn_changed) {
            zeus_opt_apply_replacements(fn, rep);
            any_changed = true;
        }
    }
    return any_changed;
}

void zeus_opt_pass_dead_internal_elim(ZeusIrModule *mod) {
    if (mod == NULL || mod->func_count == 0u) { return; }

    /* Collect defined functions into flat array for fast name lookup & worklist BFS */
    uint32_t nf = 0u;
    for (ZeusIrFunc *f = mod->funcs; f != NULL; f = f->next) { nf++; }
    if (nf == 0u) { return; }

    ZeusIrFunc **farr = (ZeusIrFunc **)calloc(nf, sizeof(ZeusIrFunc *));
    uint8_t *flive = (uint8_t *)calloc(nf, 1u);
    uint32_t *wl = (uint32_t *)calloc(nf, sizeof(uint32_t));
    if (farr == NULL || flive == NULL || wl == NULL) {
        free(farr); free(flive); free(wl);
        return;
    }

    uint32_t ht_cap = 16u;
    while (ht_cap < nf * 2u) { ht_cap *= 2u; }
    uint32_t ht_mask = ht_cap - 1u;
    uint32_t *ht = (uint32_t *)calloc(ht_cap, sizeof(uint32_t));
    if (ht == NULL) {
        free(farr); free(flive); free(wl);
        return;
    }

    uint32_t idx = 0u;
    uint32_t wl_len = 0u;
    for (ZeusIrFunc *f = mod->funcs; f != NULL; f = f->next, idx++) {
        farr[idx] = f;
        if (!f->is_static || !f->is_defined || f->is_constructor || f->is_destructor ||
            f->wasm_export_name.ptr != NULL) {
            flive[idx] = 1u;
            wl[wl_len++] = idx;
        } else if (f->name.ptr != NULL) {
            uint32_t slot = inline_ptr_hash(f->name.ptr) & ht_mask;
            while (ht[slot] != 0u) { slot = (slot + 1u) & ht_mask; }
            ht[slot] = idx + 1u;
        }
    }

    /* Any static function referenced by a global initializer (e.g. vtable/callback table) is live */
    for (ZeusIrData *d = mod->globals; d != NULL; d = d->next) {
        for (ZeusIrDataReloc *r = d->relocs; r != NULL; r = r->next) {
            if (r->sym.ptr == NULL) { continue; }
            uint32_t slot = inline_ptr_hash(r->sym.ptr) & ht_mask;
            while (ht[slot] != 0u) {
                uint32_t i = ht[slot] - 1u;
                if (farr[i]->name.ptr == r->sym.ptr) {
                    if (!flive[i]) {
                        flive[i] = 1u;
                        wl[wl_len++] = i;
                    }
                    break;
                }
                slot = (slot + 1u) & ht_mask;
            }
        }
    }

    /* BFS over IR_CALL / IR_SYM_ADDR / IR_GLOBAL_ADDR in live functions (O(1) hash lookup!) */
    for (uint32_t head = 0u; head < wl_len; head++) {
        const ZeusIrFunc *f = farr[wl[head]];
        if (!f->is_defined) { continue; }
        for (uint32_t b = 0u; b < f->block_count; b++) {
            for (uint32_t cur = f->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                 cur = f->insts[cur].next_inst) {
                const ZeusIrInst *ins = &f->insts[cur];
                if ((ins->op == IR_CALL || ins->op == IR_SYM_ADDR || ins->op == IR_GLOBAL_ADDR || ins->op == IR_TLS_ADDR) &&
                    ins->sym.ptr != NULL) {
                    uint32_t slot = inline_ptr_hash(ins->sym.ptr) & ht_mask;
                    while (ht[slot] != 0u) {
                        uint32_t i = ht[slot] - 1u;
                        if (farr[i]->name.ptr == ins->sym.ptr) {
                            if (!flive[i]) {
                                flive[i] = 1u;
                                wl[wl_len++] = i;
                            }
                            break;
                        }
                        slot = (slot + 1u) & ht_mask;
                    }
                }
            }
        }
    }
    free(ht);

    /* Unlink & free unreachable static defined functions */
    ZeusIrFunc *prev = NULL;
    ZeusIrFunc *cur = mod->funcs;
    idx = 0u;
    while (cur != NULL) {
        ZeusIrFunc *next = cur->next;
        if (!flive[idx]) {
            free(cur->blocks);
            free(cur->insts);
            free(cur->inst_lines);
            free(cur->trap_infos);
            free(cur->arg_pool);
            cur->blocks = NULL;
            cur->insts = NULL;
            cur->inst_lines = NULL;
            cur->trap_infos = NULL;
            cur->arg_pool = NULL;
            if (prev != NULL) { prev->next = next; }
            else { mod->funcs = next; }
            if (mod->funcs_tail == cur) { mod->funcs_tail = prev; }
            if (mod->func_count > 0u) { mod->func_count--; }
        } else {
            prev = cur;
        }
        cur = next;
        idx++;
    }

    free(farr);
    free(flive);
    free(wl);
}

