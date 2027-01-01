#ifndef ZEUS_OPT_H
#define ZEUS_OPT_H

#include "core/diag.h"
#include "ir/ir.h"
#include "zeus.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

typedef struct ZeusOptConfig {
    int64_t fuel;             /* < 0 = unlimited; >= 0 = max pass invocations allowed */
    const char *disable_list; /* comma-separated pass names to skip (e.g. "gvn,autovec") */
    const char *dump_after;   /* pass name to dump IR after, or "all" */
    bool opt_notes;           /* emit OptFallback notes for autovec/slp/sroa/inline/loop_bounds_elim */
    FILE *dump_out;           /* output stream for --dump-ir-after (NULL -> stderr) */
} ZeusOptConfig;

/* Run SSA optimization pipeline according to opt_level (O0/O1/O2/Os).
 * When verify_each is true, zeus_ir_verify() gates EVERY pass. */
bool zeus_opt_module(ZeusIrModule *mod, ZeusOptLevel level, bool verify_each, ZeusDiagList *diags);

/* Extended optimization entry point with pass bisection, ablation, dump & opt-notes config. */
bool zeus_opt_module_ex(ZeusIrModule *mod, ZeusOptLevel level, bool verify_each,
                        const ZeusOptConfig *cfg, ZeusDiagList *diags);

#endif /* ZEUS_OPT_H */
