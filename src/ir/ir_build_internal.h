#ifndef ZEUS_IR_BUILD_INTERNAL_H
#define ZEUS_IR_BUILD_INTERNAL_H

#include "ir/ir.h"
#include "core/zeus_core.h"
#include "frontend/const_eval.h"

#include <stdlib.h>
#include <string.h>

/* Internal namespace prefixing: keep static-archive exports strictly zeus_* */
#define ast_type_to_ir zeus_ast_type_to_ir
#define emit_alloca_entry zeus_emit_alloca_entry
#define emit_bitfield_load zeus_emit_bitfield_load
#define emit_bitfield_store zeus_emit_bitfield_store
#define emit_bool_cond zeus_emit_bool_cond
#define emit_bool_cond_typed zeus_emit_bool_cond_typed
#define emit_const_f zeus_emit_const_f
#define emit_const_ld16 zeus_emit_const_ld16
#define emit_convert zeus_emit_convert
#define emit_copy_mem zeus_emit_copy_mem
#define emit_i128_binop zeus_emit_i128_binop
#define emit_ld16_cmp zeus_emit_ld16_cmp
#define emit_ld16_helper_call zeus_emit_ld16_helper_call
#define emit_ptr_offset zeus_emit_ptr_offset
#define emit_safec_bounds_check zeus_emit_safec_bounds_check
#define emit_safec_count_to_pi zeus_emit_safec_count_to_pi
#define emit_safec_hi_from_const_meta zeus_emit_safec_hi_from_const_meta
#define emit_safec_hi_from_count zeus_emit_safec_hi_from_count
#define emit_safec_hi_from_mul zeus_emit_safec_hi_from_mul
#define emit_safec_mem_call_checks zeus_emit_safec_mem_call_checks
#define emit_safec_nt_scan zeus_emit_safec_nt_scan
#define emit_safec_nt_scan_unbounded zeus_emit_safec_nt_scan_unbounded
#define emit_safec_null_check zeus_emit_safec_null_check
#define emit_safec_panic_runtime_helper zeus_emit_safec_panic_runtime_helper
#define emit_safec_single_hi zeus_emit_safec_single_hi
#define emit_safec_strnlen_check zeus_emit_safec_strnlen_check
#define emit_safec_trap_if zeus_emit_safec_trap_if
#define emit_ubsan_call_only zeus_emit_ubsan_call_only
#define emit_ubsan_runtime_helper zeus_emit_ubsan_runtime_helper
#define emit_ubsan_trap_if zeus_emit_ubsan_trap_if
#define emit_zero_mem zeus_emit_zero_mem
#define f64_to_f128 zeus_f64_to_f128
#define f64_to_f80 zeus_f64_to_f80
#define i128_load_pair zeus_i128_load_pair
#define i128_make_const zeus_i128_make_const
#define i128_make_pair zeus_i128_make_pair
#define i128_neg_pair zeus_i128_neg_pair
#define intern_rodata_string_aligned zeus_intern_rodata_string_aligned
#define ir_record_line zeus_ir_record_line
#define lower_binop_value zeus_lower_binop_value
#define lower_call_general zeus_lower_call_general
#define lower_deref_ptr_checked zeus_lower_deref_ptr_checked
#define lower_expr zeus_lower_expr
#define lower_lvalue_addr zeus_lower_lvalue_addr
#define lower_wide_ptr zeus_lower_wide_ptr
#define make_ld16_abi zeus_make_ld16_abi
#define make_scalar_abi zeus_make_scalar_abi
#define mark_func_needed zeus_mark_func_needed
#define safec_apply_type_bounds zeus_safec_apply_type_bounds
#define safec_compute_member_bounds zeus_safec_compute_member_bounds
#define safec_fallback_wide_bounds zeus_safec_fallback_wide_bounds
#define safec_is_coupled_local_assign zeus_safec_is_coupled_local_assign
#define safec_is_counted_or_sized zeus_safec_is_counted_or_sized
#define safec_is_strto_func zeus_safec_is_strto_func
#define safec_mark_ir_unsafe_used zeus_safec_mark_ir_unsafe_used
#define safec_meta_eval_const_count zeus_safec_meta_eval_const_count
#define safec_narrow_var_bounds zeus_safec_narrow_var_bounds
#define safec_os_param_accepts_null zeus_safec_os_param_accepts_null
#define safec_out_param_wide_var zeus_safec_out_param_wide_var
#define safec_scan_mutated_params zeus_safec_scan_mutated_params
#define safec_type_is_nt_ptr zeus_safec_type_is_nt_ptr
#define safec_type_is_nullable zeus_safec_type_is_nullable
#define safec_var_is_wide zeus_safec_var_is_wide
#define safec_var_type_meta zeus_safec_var_type_meta


typedef struct LoopTargets {
    uint32_t break_bb;
    uint32_t continue_bb;
} LoopTargets;

typedef struct LabelEntry {
    ZeusStr name;
    uint32_t bb_id;
    struct LabelEntry *next;
} LabelEntry;

typedef struct CaseMapEntry {
    const ZeusStmt *case_stmt;
    uint32_t bb_id;
    struct CaseMapEntry *next;
} CaseMapEntry;

typedef struct IrBuilder {
    const ZeusTarget *target;
    ZeusArena *arena;
    ZeusInterner *interner;
    ZeusDiagList *diags;
    ZeusIrModule *mod;

    ZeusIrFunc *fn;
    uint32_t cur_bb;
    uint32_t cur_line;
    const char *cur_file;
    bool record_lines;
    uint32_t *local_allocas; /* var->id -> IR_ALLOCA inst id */
    uint32_t *local_lo_allocas; /* Safe C wide ptr lo alloca (or ZEUS_IR_NONE) */
    uint32_t *local_hi_allocas; /* Safe C wide ptr hi alloca (or ZEUS_IR_NONE) */
    uint8_t *local_needs_wide; /* 1 if local/param var->id requires Safe C wide {lo, hi} slots */
    uint32_t local_count;

    bool safec_mode;
    uint32_t safec_flags;
    bool safec_panic_msg;
    bool safec_no_bounds;
    bool safec_in_unsafe_stmt;
    bool safec_cur_ovf_proven;
    uint32_t safec_unsafe_region_id;
    ZeusSafeCProgMeta *safec_prog_meta;
    const ZeusIrCallInfo *safec_panic_ci;
    const char *safec_str_keys[32];
    ZeusStr safec_str_syms[32];
    uint32_t safec_str_cnt;
    uint32_t ubsan_flags;
    bool needs_ubsan_rt;
    bool needs_safec_panic_rt;
    bool instrument_functions;
    bool in_addr_of;
    const ZeusFunc *cur_ast_func;
    const ZeusSafeCContractTable *user_contracts;

    LoopTargets loop_stack[512];
    uint32_t loop_depth;
    LabelEntry *labels;
    const ZeusStmt **case_ht_keys;
    uint32_t *case_ht_vals;
    uint32_t case_ht_cap;
    uint32_t case_ht_cnt;
    uint32_t clit_counter;
    uint8_t *needed_funcs;
    const ZeusFunc **func_queue;
    uint32_t func_q_head;
    uint32_t func_q_tail;
    uint32_t func_cap;
    uint32_t cur_ast_fn_id;
    bool emitted_atomic_locks;
    bool had_error;
} IrBuilder;

typedef struct ScWidePtr {
    uint32_t ptr;
    uint32_t lo;
    uint32_t hi;
    bool has_bounds;
    bool is_nt;
} ScWidePtr;

static inline bool is_ldouble16(const ZeusType *ty) {
    return ty != NULL && ty->kind == TY_LDOUBLE && ty->size == 16u;
}

static inline bool is_int128(const ZeusType *ty) {
    return ty != NULL && (ty->kind == TY_INT128 || ty->kind == TY_UINT128);
}

static inline bool is_mem_value(const ZeusType *ty) {
    return zeus_type_is_aggregate(ty) || is_ldouble16(ty) || is_int128(ty);
}

void ir_record_line(ZeusIrFunc *fn, uint32_t id, uint32_t line);

static inline uint32_t ir_new_block(ZeusIrFunc *fn) { return zeus_ir_new_block(fn); }
static inline ZeusIrInst *ir_alloc_inst(ZeusIrFunc *fn, ZeusIrOp op, ZeusIrType ty) {
    return zeus_ir_alloc_inst(fn, op, ty);
}
static inline void ir_append_inst_b(IrBuilder *b, uint32_t inst_id) {
    zeus_ir_append_inst(b->fn, b->cur_bb, inst_id);
    if (b->record_lines) { ir_record_line(b->fn, inst_id, b->cur_line); }
}
static inline bool ir_block_terminated(const ZeusIrFunc *fn, uint32_t bb_id) {
    uint32_t last = fn->blocks[bb_id].last_inst;
    return last != ZEUS_IR_NONE && zeus_ir_op_is_terminator(fn->insts[last].op);
}

static inline ZeusIrInst *ir_emit_append_fast(IrBuilder *b, ZeusIrOp op, ZeusIrType ty,
                                             uint32_t a, uint32_t b_arg, uint32_t c) {
    ZeusIrFunc *fn = b->fn;
    if (fn->inst_count >= fn->inst_cap) {
        ZeusIrInst *ins = zeus_ir_alloc_inst(fn, op, ty);
        ins->a = a;
        ins->b = b_arg;
        ins->c = c;
        zeus_ir_append_inst(fn, b->cur_bb, ins->id);
        if (b->record_lines) { ir_record_line(fn, ins->id, b->cur_line); }
        return ins;
    }
    uint32_t id = fn->inst_count++;
    uint32_t bb_id = b->cur_bb;
    ZeusIrBlock *bb = &fn->blocks[bb_id];
    ZeusIrInst *ins = &fn->insts[id];
    ins->op = (uint8_t)op;
    ins->type = (uint8_t)ty;
    ins->cmp = 0u;
    ins->is_volatile = false;
    ins->id = id;
    ins->block_id = bb_id;
    uint32_t prev = bb->last_inst;
    ins->prev_inst = prev;
    ins->next_inst = ZEUS_IR_NONE;
    ins->a = a;
    ins->b = b_arg;
    ins->c = c;
    ins->arg_start = 0u;
    ins->arg_count = 0u;
    ins->imm_u64 = 0u;
    ins->imm_f64 = 0.0;
    ins->call = NULL;
    if (prev == ZEUS_IR_NONE) {
        bb->first_inst = id;
    } else {
        fn->insts[prev].next_inst = id;
    }
    bb->last_inst = id;
    if (b->record_lines) { ir_record_line(fn, id, b->cur_line); }
    return ins;
}

static inline uint32_t emit_inst(IrBuilder *b, ZeusIrOp op, ZeusIrType ty,
                                 uint32_t a, uint32_t b_arg, uint32_t c) {
    return ir_emit_append_fast(b, op, ty, a, b_arg, c)->id;
}

static inline uint32_t emit_const_i(IrBuilder *b, ZeusIrType ty, uint64_t val) {
    ZeusIrInst *ins = ir_emit_append_fast(b, IR_CONST_I, ty, ZEUS_IR_NONE, ZEUS_IR_NONE, ZEUS_IR_NONE);
    ins->imm_u64 = val;
    return ins->id;
}


static inline uint32_t emit_icmp(IrBuilder *b, ZeusIrCmp cmp, uint32_t lhs, uint32_t rhs) {
    ZeusIrInst *ins = ir_emit_append_fast(b, IR_ICMP, IR_I32, lhs, rhs, ZEUS_IR_NONE);
    ins->cmp = (uint8_t)cmp;
    return ins->id;
}

static inline uint32_t emit_fcmp(IrBuilder *b, ZeusIrCmp cmp, uint32_t lhs, uint32_t rhs) {
    ZeusIrInst *ins = ir_emit_append_fast(b, IR_FCMP, IR_I32, lhs, rhs, ZEUS_IR_NONE);
    ins->cmp = (uint8_t)cmp;
    return ins->id;
}


/* ir_build.c internal helpers */
void mark_func_needed(IrBuilder *b, const ZeusFunc *f);
uint32_t emit_ptr_offset(IrBuilder *b, uint32_t ptr, uint64_t offset);
uint32_t emit_alloca_entry(IrBuilder *b, uint64_t size, uint32_t align);
ZeusStr intern_rodata_string_aligned(IrBuilder *b, ZeusStr str, uint32_t align);
uint32_t lower_lvalue_addr(IrBuilder *b, const ZeusExpr *e);
uint32_t lower_expr(IrBuilder *b, const ZeusExpr *e);
uint32_t lower_binop_value(IrBuilder *b, ZeusBinOp op, const ZeusType *ty,
                           uint32_t lhs, uint32_t rhs);
uint32_t lower_call_general(IrBuilder *b, const ZeusExpr *e, ZeusIrType ty,
                            uint32_t **out_eval_args);
uint32_t emit_const_f(IrBuilder *b, ZeusIrType ty, double val);

/* ir_build_abi.c internal helpers */
void f64_to_f128(double d, uint64_t *out_lo, uint64_t *out_hi);
void f64_to_f80(double d, uint8_t out16[16]);
ZeusIrType ast_type_to_ir(const ZeusType *ty);
ZeusAbiType make_ld16_abi(const ZeusTarget *t);
ZeusAbiType make_scalar_abi(ZeusIrType ir_ty, bool is_signed, const ZeusTarget *t);
uint32_t emit_const_ld16(IrBuilder *b, double d);
uint32_t emit_ld16_helper_call(IrBuilder *b, const char *sym_name, uint32_t argc,
                               const uint32_t *args, const ZeusAbiType *arg_abis,
                               ZeusIrType ret_ty, ZeusAbiType ret_abi);
uint32_t emit_ld16_cmp(IrBuilder *b, ZeusBinOp op, uint32_t lhs, uint32_t rhs);
void i128_load_pair(IrBuilder *b, uint32_t ptr, uint32_t *out_lo, uint32_t *out_hi);
uint32_t i128_make_pair(IrBuilder *b, uint32_t lo, uint32_t hi);
uint32_t i128_make_const(IrBuilder *b, uint64_t lo, uint64_t hi);
void i128_neg_pair(IrBuilder *b, uint32_t alo, uint32_t ahi, uint32_t *out_lo, uint32_t *out_hi);
uint32_t emit_i128_binop(IrBuilder *b, ZeusBinOp op, bool is_u,
                         uint32_t lhs, uint32_t rhs);
uint32_t emit_bool_cond_typed(IrBuilder *b, uint32_t val, const ZeusType *expr_ty);
uint32_t emit_bool_cond(IrBuilder *b, uint32_t val);
uint32_t emit_convert(IrBuilder *b, uint32_t val, const ZeusType *from_ty,
                      const ZeusType *to_ty);
void emit_zero_mem(IrBuilder *b, uint32_t dst_ptr, uint64_t size);
void emit_copy_mem(IrBuilder *b, uint32_t dst_ptr, uint32_t src_ptr, uint64_t size);
void emit_bitfield_store(IrBuilder *b, uint32_t unit_addr, const ZeusField *f,
                         uint32_t val, bool is_volatile);
uint32_t emit_bitfield_load(IrBuilder *b, uint32_t unit_addr, const ZeusField *f,
                            bool is_volatile);

/* ir_build_safec.c internal helpers */
void safec_mark_ir_unsafe_used(IrBuilder *b);
bool safec_os_param_accepts_null(const IrBuilder *b, const ZeusExpr *callee, uint32_t param_idx);
void emit_safec_trap_if(IrBuilder *b, uint32_t cond_i32, const char *reason, ZeusSourceLoc loc);
void emit_ubsan_call_only(IrBuilder *b, ZeusSourceLoc loc, const char *kind);
void emit_ubsan_trap_if(IrBuilder *b, uint32_t cond_i32, ZeusSourceLoc loc, const char *kind);
void emit_ubsan_runtime_helper(IrBuilder *b);
void emit_safec_panic_runtime_helper(IrBuilder *b);
void emit_safec_null_check(IrBuilder *b, uint32_t ptr_val, ZeusSourceLoc loc);
void emit_safec_bounds_check(IrBuilder *b, uint32_t ptr, uint32_t lo, uint32_t hi,
                             uint64_t access_bytes, ZeusSourceLoc loc);
uint32_t emit_safec_count_to_pi(IrBuilder *b, uint32_t cnt_val, const ZeusType *cnt_ty,
                                uint32_t not_null, bool allow_null, ZeusSourceLoc loc);
uint32_t emit_safec_hi_from_count(IrBuilder *b, uint32_t base_ptr, uint32_t cnt_val,
                                  const ZeusType *cnt_ty, uint64_t elem_sz,
                                  bool allow_null, ZeusSourceLoc loc);
uint32_t emit_safec_hi_from_mul(IrBuilder *b, uint32_t base_ptr,
                                uint32_t a_val, const ZeusType *a_ty,
                                uint32_t b_val, const ZeusType *b_ty,
                                bool allow_null, ZeusSourceLoc loc);
uint32_t emit_safec_single_hi(IrBuilder *b, uint32_t ptr, uint64_t esz);
uint32_t emit_safec_nt_scan_unbounded(IrBuilder *b, uint32_t ptr, bool include_nul);
uint32_t emit_safec_nt_scan(IrBuilder *b, const ScWidePtr *w, ZeusSourceLoc loc);
void emit_safec_strnlen_check(IrBuilder *b, const ScWidePtr *w,
                              uint32_t maxlen_val, const ZeusType *maxlen_ty,
                              ZeusSourceLoc loc);
void emit_safec_mem_call_checks(IrBuilder *b, const char *mem_fn,
                                const ScWidePtr *arg_wides,
                                const uint32_t *arg_vals,
                                const ZeusExpr *const *arg_exprs,
                                uint32_t n, ZeusSourceLoc loc);
bool safec_type_is_nt_ptr(const ZeusType *ty);
bool safec_type_is_nullable(const ZeusType *ty);
bool safec_is_counted_or_sized(uint8_t bk);
bool safec_meta_eval_const_count(const ZeusSafeCTypeMeta *m, uint64_t *out_val,
                                 const ZeusType **out_ty);
uint32_t emit_safec_hi_from_const_meta(IrBuilder *b, uint32_t base_ptr,
                                       const ZeusType *ptr_ty, const ZeusSafeCTypeMeta *m,
                                       uint64_t const_cnt, const ZeusType *cnt_ty,
                                       ZeusSourceLoc loc);
bool safec_is_strto_func(const ZeusExpr *callee);
const ZeusVar *safec_out_param_wide_var(const IrBuilder *b, const ZeusExpr *arg);
bool safec_var_is_wide(const IrBuilder *b, const ZeusVar *var);
const ZeusSafeCTypeMeta *safec_var_type_meta(const IrBuilder *b, const ZeusVar *var);
bool safec_is_coupled_local_assign(const IrBuilder *b, const ZeusExpr *ptr_assign,
                                   const ZeusExpr *cnt_assign);
void safec_narrow_var_bounds(IrBuilder *b, const ZeusVar *var, ScWidePtr *w,
                             const ZeusType *rhs_ty, ZeusSourceLoc loc);
void safec_scan_mutated_params(IrBuilder *b, const ZeusFunc *ast_fn);
void safec_apply_type_bounds(IrBuilder *b, const ZeusType *ty, ScWidePtr *out, bool scan_nt);
void safec_fallback_wide_bounds(IrBuilder *b, const ZeusType *ty, ScWidePtr *w);
void safec_compute_member_bounds(IrBuilder *b, const ZeusExpr *mem_expr,
                                 uint32_t st_base, uint32_t pv, ScWidePtr *out);
uint32_t lower_deref_ptr_checked(IrBuilder *b, const ZeusExpr *ptr_expr,
                                 const ZeusType *deref_ty, uint8_t flags, ZeusSourceLoc loc);
void lower_wide_ptr(IrBuilder *b, const ZeusExpr *e, ScWidePtr *out);

#endif /* ZEUS_IR_BUILD_INTERNAL_H */
