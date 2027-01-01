#ifndef ZEUS_SAFEC_INTERNAL_H
#define ZEUS_SAFEC_INTERNAL_H

#include "core/arena.h"
#include "core/diag.h"
#include "core/intern.h"
#include "core/zeus_core.h"
#include "core/target.h"
#include "frontend/ast.h"
#include "zeus.h"
#include "safec/sc_meta.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

/* Internal namespace prefixing: keep static-archive exports strictly zeus_* */
#define sc_atomics_check_program zeus_sc_atomics_check_program
#define sc_bounds_static_check_program zeus_sc_bounds_static_check_program
#define sc_cfg_build zeus_sc_cfg_build
#define sc_cfg_dump zeus_sc_cfg_dump
#define sc_contract_emit_ir zeus_sc_contract_emit_ir
#define sc_emit_unsafe_audit_and_forbid zeus_sc_emit_unsafe_audit_and_forbid
#define sc_error zeus_sc_error
#define sc_errorf zeus_sc_errorf
#define sc_errorf_span2 zeus_sc_errorf_span2
#define sc_expr_is_noreturn zeus_sc_expr_is_noreturn
#define sc_func_is_system_or_legacy zeus_sc_func_is_system_or_legacy
#define sc_get_func_summary zeus_sc_get_func_summary
#define sc_global_is_system_or_legacy zeus_sc_global_is_system_or_legacy
#define sc_init_null_check_program zeus_sc_init_null_check_program
#define sc_libc_dealloc_family zeus_sc_libc_dealloc_family
#define sc_libc_is_allocator zeus_sc_libc_is_allocator
#define sc_libc_is_pure zeus_sc_libc_is_pure
#define sc_libc_returns_nullable zeus_sc_libc_returns_nullable
#define sc_mark_unsafe_used zeus_sc_mark_unsafe_used
#define sc_note zeus_sc_note
#define sc_ownership_check_program zeus_sc_ownership_check_program
#define sc_subset_check zeus_sc_subset_check
#define sc_summary_compute_program zeus_sc_summary_compute_program
#define sc_summary_param_freed zeus_sc_summary_param_freed
#define sc_summary_param_mutated zeus_sc_summary_param_mutated
#define sc_tags_check_program zeus_sc_tags_check_program
#define sc_threads_check_program zeus_sc_threads_check_program
#define sc_type_bounds_kind zeus_sc_type_bounds_kind
#define sc_type_contains_atomic_or_lock zeus_sc_type_contains_atomic_or_lock
#define sc_type_contains_interface zeus_sc_type_contains_interface
#define sc_type_contains_owned zeus_sc_type_contains_owned
#define sc_type_contains_pointer zeus_sc_type_contains_pointer
#define sc_type_has_fam zeus_sc_type_has_fam
#define sc_type_is_capability zeus_sc_type_is_capability
#define sc_type_is_interface zeus_sc_type_is_interface
#define sc_type_is_must_init zeus_sc_type_is_must_init
#define sc_type_is_no_padding zeus_sc_type_is_no_padding
#define sc_type_is_null_terminated zeus_sc_type_is_null_terminated
#define sc_type_is_nullable zeus_sc_type_is_nullable
#define sc_type_is_owned zeus_sc_type_is_owned
#define sc_type_is_owned_handle zeus_sc_type_is_owned_handle
#define sc_type_is_private zeus_sc_type_is_private
#define sc_type_is_tagged_union zeus_sc_type_is_tagged_union
#define sc_type_is_view zeus_sc_type_is_view
#define sc_type_nullability zeus_sc_type_nullability
#define sc_type_param_flow zeus_sc_type_param_flow
#define sc_type_ptr_kind zeus_sc_type_ptr_kind
#define sc_unwrap_truthy_cast zeus_sc_unwrap_truthy_cast


typedef struct ScFuncSummary {
    bool valid;             /* true iff intra-TU defined non-system, non-legacy, non-unsafe fn */
    bool reads_only;        /* writes no memory reachable through params or globals */
    bool no_free;           /* performs no dealloc/realloc/_Empties/_Resets_pool or _Owned write */
    bool mutates_globals;   /* may write to any global/static variable */
    bool disjoint_params;   /* does not store one param pointer into another param's memory */
    uint64_t param_mut_mask;  /* bit i = 1 iff param i (0..63) may be mutated */
    uint64_t param_free_mask; /* bit i = 1 iff param i (0..63) may be freed or have _Owned mutated */
    bool mutates_hi_params; /* conservative flag when param_count > 64 */
} ScFuncSummary;

typedef struct ScContext {
    const ZeusProgram *prog;
    const ZeusTarget *target;
    ZeusArena *arena;
    ZeusInterner *interner;
    ZeusDiagList *diags;
    uint32_t flags;             /* ZeusSafeCFlags */
    ZeusSafeCBoundsMode bounds_mode;
    uint32_t dump_flags;
    bool had_error;
    bool in_unsafe;
    uint32_t active_unsafe_id;
    ScFuncSummary *summaries;   /* Intra-TU callee summaries indexed by ZeusFunc.id */
    uint32_t summary_count;
    const ZeusFunc **dealloc_funcs; /* Subset of prog->funcs with has_dealloc (O(1) in typical TUs) */
    uint32_t dealloc_func_count;
    const ZeusSafeCContractTable *user_contracts;
} ScContext;

/* ---------- Diagnostics & __unsafe tracking (sc_diag.c) ---------- */

/* Report a Safe C violation. If currently inside an __unsafe region (and !even_in_unsafe),
 * marks that __unsafe region as used and suppresses the diagnostic.
 * Returns true if an error was emitted, false if suppressed by __unsafe. */
bool sc_error(ScContext *sc, uint32_t code, ZeusSourceLoc loc, bool even_in_unsafe,
              const char *msg, const char *fix_note);

bool sc_errorf(ScContext *sc, uint32_t code, ZeusSourceLoc loc, bool even_in_unsafe,
               const char *fix_note, const char *fmt, ...) ZEUS_PRINTF_LIKE(6, 7);

bool sc_errorf_span2(ScContext *sc, uint32_t code, ZeusSourceLoc loc,
                     ZeusSourceLoc sec_loc, const char *sec_label,
                     bool even_in_unsafe, const char *fix_note, const char *fmt, ...)
    ZEUS_PRINTF_LIKE(8, 9);

void sc_note(ScContext *sc, ZeusSourceLoc loc, const char *fmt, ...) ZEUS_PRINTF_LIKE(3, 4);

void sc_mark_unsafe_used(ScContext *sc, uint32_t region_id);
void sc_emit_unsafe_audit_and_forbid(ScContext *sc);
void zeus_safec_emit_unused_unsafe_warnings(const ZeusProgram *prog, ZeusDiagList *diags,
                                            uint32_t safec_flags);

/* ---------- Type & Promise Queries (sc_types.c) ---------- */

ZeusSafeCPtrKind sc_type_ptr_kind(const ZeusType *ty);
ZeusSafeCNullability sc_type_nullability(const ZeusType *ty);
ZeusSafeCBoundsKind sc_type_bounds_kind(const ZeusType *ty);
ZeusSafeCParamFlow sc_type_param_flow(const ZeusType *ty);
bool sc_type_is_nullable(const ZeusType *ty);
bool sc_type_is_owned(const ZeusType *ty);
bool sc_type_is_owned_handle(const ZeusType *ty);
bool sc_type_is_null_terminated(const ZeusType *ty);
bool sc_type_contains_pointer(const ZeusType *ty, uint32_t depth);
bool sc_type_contains_owned(const ZeusType *ty, uint32_t depth);
bool sc_type_contains_interface(const ZeusType *ty, uint32_t depth);
bool sc_type_contains_atomic_or_lock(const ZeusType *ty, uint32_t depth);
bool sc_type_is_view(const ZeusType *ty);
bool sc_type_is_interface(const ZeusType *ty);
bool sc_type_is_private(const ZeusType *ty);
bool sc_type_is_capability(const ZeusType *ty);
bool sc_type_is_no_padding(const ZeusType *ty);
bool sc_type_is_must_init(const ZeusType *ty);
bool sc_type_is_tagged_union(const ZeusType *ty);
bool sc_type_has_fam(const ZeusType *ty);
bool sc_func_is_system_or_legacy(const ZeusFunc *fn);
bool sc_global_is_system_or_legacy(const ZeusGlobal *g);

/* Canonical libc return/deallocator helpers */
bool sc_libc_returns_nullable(const char *name);
const char *sc_libc_dealloc_family(const char *name);
bool sc_libc_is_allocator(const char *name);
bool sc_libc_is_pure(const char *name);

/* ---------- Unified Typed CFG (sc_cfg.c) ---------- */

typedef enum ScEdgeKind {
    SC_EDGE_UNCOND = 0,
    SC_EDGE_TRUE,
    SC_EDGE_FALSE,
    SC_EDGE_CASE,
    SC_EDGE_DEFAULT
} ScEdgeKind;

typedef struct ScEdge {
    uint32_t target;
    uint8_t kind;     /* ScEdgeKind */
    int64_t case_val; /* valid when kind == SC_EDGE_CASE */
} ScEdge;

typedef enum ScOpKind {
    SC_OP_SCOPE_BEGIN = 0,
    SC_OP_SCOPE_END,
    SC_OP_DECL,
    SC_OP_EVAL,
    SC_OP_BRANCH,
    SC_OP_SWITCH,
    SC_OP_RETURN,
    SC_OP_UNREACHABLE
} ScOpKind;

typedef struct ScOp {
    uint8_t kind;        /* ScOpKind */
    bool in_unsafe;
    uint32_t unsafe_id;  /* UINT32_MAX if not inside __unsafe */
    ZeusSourceLoc loc;
    uint32_t scope_id;
    const ZeusVar *var;
    const ZeusInit *init;
    const ZeusExpr *expr;
    const ZeusStmt *stmt;
    const ZeusVar **scope_vars;
    uint32_t scope_var_count;
} ScOp;

typedef struct ScBlock {
    uint32_t id;
    ScOp *ops;
    uint32_t op_count;
    uint32_t op_cap;
    ScEdge *succs;
    uint32_t succ_count;
    uint32_t succ_cap;
    uint32_t *preds;
    uint32_t pred_count;
    uint32_t pred_cap;
    uint32_t rpo_idx;
    bool reachable;
    bool is_loop_header;
    const ZeusStmt *for_loop_stmt; /* STMT_FOR if this block is the loop condition header */
} ScBlock;

typedef struct ScCfg {
    const ZeusFunc *func;
    ScBlock *blocks;
    uint32_t block_count;
    uint32_t block_cap;
    uint32_t entry_bb;
    uint32_t exit_bb;
    uint32_t *rpo_order;
    uint32_t rpo_count;
    uint32_t var_count;
    const ZeusVar **vars;
} ScCfg;

ScCfg *sc_cfg_build(ScContext *sc, const ZeusFunc *fn);
void sc_cfg_dump(const ScCfg *cfg, FILE *out);
bool sc_expr_is_noreturn(const ZeusExpr *e);
const ZeusExpr *sc_unwrap_truthy_cast(const ZeusExpr *e);

/* ---------- Pass 1: Fail-Closed Subset & Static Rules (sc_subset.c) ---------- */

void sc_subset_check(ScContext *sc);

/* ---------- Intra-TU Callee Effect & Alias Summaries (sc_summary.c) ---------- */

void sc_summary_compute_program(ScContext *sc, ScCfg **func_cfgs);
const ScFuncSummary *sc_get_func_summary(const ScContext *sc, const ZeusFunc *fn);
bool sc_summary_param_mutated(const ScFuncSummary *s, uint32_t param_idx);
bool sc_summary_param_freed(const ScFuncSummary *s, uint32_t param_idx);

/* ---------- Pass 2: Definite Init & Nullability Safety (sc_init_null.c) ---------- */

void sc_init_null_check_program(ScContext *sc, ScCfg **func_cfgs);

/* ---------- Pass 3: Ownership, Borrows, Leaks, Realloc & Pools (sc_ownership.c) ---------- */

void sc_ownership_check_program(ScContext *sc, ScCfg **func_cfgs);

/* ---------- Pass 4: Static Bounds Prover (DBM), _Pre & Coupled Counts (sc_bounds_static.c) ---------- */

void sc_bounds_static_check_program(ScContext *sc, ScCfg **func_cfgs);

/* ---------- Pass 5: Tagged Unions (sc_tags.c) ---------- */

void sc_tags_check_program(ScContext *sc, ScCfg **func_cfgs);

/* ---------- Pass 6: Concurrency Safety, Locks, _Send & Atomics (sc_threads.c) ---------- */

void sc_threads_check_program(ScContext *sc, ScCfg **func_cfgs);

/* ---------- Pass 6b: C11 <stdatomic.h> Memory-Ordering Static Analyzer (sc_atomics.c) ---------- */

void sc_atomics_check_program(ScContext *sc, ScCfg **func_cfgs);

/* ---------- Cross-TU Contract Hash Symbols (sc_contract.c) ---------- */

typedef struct ZeusIrModule ZeusIrModule;
void sc_contract_emit_ir(ZeusIrModule *mod, const ZeusProgram *prog, const ZeusTarget *target,
                         ZeusArena *arena, ZeusInterner *interner, uint32_t safec_flags);

/* ---------- Driver Entry Point (sc_driver.c) ---------- */

bool zeus_safec_check_program(const ZeusProgram *prog, const ZeusTarget *target,
                             ZeusArena *arena, ZeusInterner *interner,
                             ZeusDiagList *diags, uint32_t safec_flags,
                             ZeusSafeCBoundsMode bounds_mode, uint32_t dump_flags,
                             const ZeusSafeCContractTable *user_contracts);

#endif /* ZEUS_SAFEC_INTERNAL_H */
