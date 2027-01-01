#include "safec/sc_internal.h"

#include <string.h>

bool zeus_safec_check_program(const ZeusProgram *prog, const ZeusTarget *target,
                             ZeusArena *arena, ZeusInterner *interner,
                             ZeusDiagList *diags, uint32_t safec_flags,
                             ZeusSafeCBoundsMode bounds_mode, uint32_t dump_flags,
                             const ZeusSafeCContractTable *user_contracts) {
    if (prog == NULL || target == NULL || arena == NULL || diags == NULL) {
        return false;
    }
    size_t start_errors = diags->error_count;

    ScContext sc;
    memset(&sc, 0, sizeof(sc));
    sc.prog = prog;
    sc.target = target;
    sc.arena = arena;
    sc.interner = interner;
    sc.diags = diags;
    sc.flags = safec_flags;
    sc.bounds_mode = (bounds_mode == ZEUS_SAFEC_BOUNDS_DEFAULT)
                         ? ZEUS_SAFEC_BOUNDS_RUNTIME
                         : bounds_mode;
    sc.dump_flags = dump_flags;
    sc.active_unsafe_id = UINT32_MAX;
    sc.user_contracts = user_contracts;

    /* Precompute compact list of deallocator-declaring functions once (avoids O(F*C) scans) */
    uint32_t dcnt = 0u;
    for (const ZeusFunc *fn = prog->funcs; fn != NULL; fn = fn->next) {
        if (fn->safec != NULL && fn->safec->has_dealloc && fn->safec->dealloc_fn.ptr != NULL) {
            dcnt++;
        }
    }
    if (dcnt > 0u) {
        sc.dealloc_funcs = ZEUS_ARENA_ALLOC_ARRAY(arena, const ZeusFunc *, dcnt);
        uint32_t di = 0u;
        for (const ZeusFunc *fn = prog->funcs; fn != NULL; fn = fn->next) {
            if (fn->safec != NULL && fn->safec->has_dealloc && fn->safec->dealloc_fn.ptr != NULL) {
                sc.dealloc_funcs[di++] = fn;
            }
        }
        sc.dealloc_func_count = di;
    }

    /* Pass 1 (S2): Fail-closed subset, casts, eval-order, FAM, libc, formats, callbacks */
    sc_subset_check(&sc);
    if (zeus_diag_limit_reached(sc.diags)) {
        return false;
    }

    /* Build unified Typed CFG once per defined non-system/non-legacy function (S2) */
    ScCfg **func_cfgs = prog->func_count > 0u
                            ? ZEUS_ARENA_NEW_ARRAY(arena, ScCfg *, prog->func_count)
                            : NULL;
    for (const ZeusFunc *fn = prog->funcs; fn != NULL; fn = fn->next) {
        if (!fn->is_defined || fn->body == NULL || sc_func_is_system_or_legacy(fn)) {
            continue;
        }
        ScCfg *cfg = sc_cfg_build(&sc, fn);
        if (cfg == NULL) { continue; }
        if (func_cfgs != NULL && fn->id < prog->func_count) {
            func_cfgs[fn->id] = cfg;
        }
        if ((sc.dump_flags & ZEUS_DUMP_SAFEC_CFG) != 0u) {
            sc_cfg_dump(cfg, stderr);
        }
    }

    /* Intra-TU callee effect/alias summaries (callees-first Tarjan SCC order, C10.2) */
    if (func_cfgs != NULL) {
        sc_summary_compute_program(&sc, func_cfgs);
    }

    /* Pass 2 (S3): Definite initialization & flow-sensitive nullability (Tarjan SCC order) */
    if (func_cfgs != NULL && !zeus_diag_limit_reached(sc.diags)) {
        sc_init_null_check_program(&sc, func_cfgs);
    }

    /* Pass 3 (S4 + S6 pools): Ownership, borrow checker, leaks, _View, _Empties, realloc, pools */
    if (!zeus_diag_limit_reached(sc.diags)) {
        sc_ownership_check_program(&sc, func_cfgs);
    }

    /* Pass 4 (S5): Static bounds prover (DBM), _Pre(cond), coupled counts & check elision */
    if (func_cfgs != NULL && !zeus_diag_limit_reached(sc.diags)) {
        sc_bounds_static_check_program(&sc, func_cfgs);
    }

    /* Pass 5 (S6): Tagged unions (_Tagged_by, _When, Written bit, exhaustive switch) */
    if (func_cfgs != NULL && !zeus_diag_limit_reached(sc.diags)) {
        sc_tags_check_program(&sc, func_cfgs);
    }

    /* Pass 6 (S7): Concurrency safety (mutable global ban, lockset, _Send, atomics, signals) */
    if (!zeus_diag_limit_reached(sc.diags)) {
        sc_threads_check_program(&sc, func_cfgs);
    }

    /* Pass 6b (C17 M3): C11 <stdatomic.h> memory-ordering static analyzer */
    if (func_cfgs != NULL && !zeus_diag_limit_reached(sc.diags)) {
        sc_atomics_check_program(&sc, func_cfgs);
    }

    /* Emit -Rsafe-c-unsafe audit remarks & ZEUS_SAFEC_FORBID_UNSAFE errors
     * (-Wunused-unsafe is emitted after IR lowering so suppressed runtime checks count too) */
    if (!zeus_diag_limit_reached(sc.diags)) {
        sc_emit_unsafe_audit_and_forbid(&sc);
    }

    return !sc.had_error && diags->error_count == start_errors;
}
