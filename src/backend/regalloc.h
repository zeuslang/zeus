#ifndef ZEUS_REGALLOC_H
#define ZEUS_REGALLOC_H

#include "core/arena.h"
#include "core/diag.h"
#include "ir/ir.h"
#include "opt/opt.h"

#include <stdbool.h>
#include <stdint.h>

typedef struct ZeusRegAlloc {
    uint32_t inst_count;
    int8_t *reg;               /* inst_id -> physical reg (0..31), or -1 if spilled/unallocated */
    uint8_t *is_fp;            /* inst_id -> 1 if FP register class, 0 if GP */
    uint32_t *spill_slot;      /* inst_id -> colored 8-byte spill slot (or UINT32_MAX if none) */
    uint32_t spill_slot_count; /* total unique 8-byte spill slots after interval coloring */
    uint32_t callee_gp_mask;   /* bit i set => ARM64 X(i) callee-saved reg used (bits 19..28) */
    uint32_t callee_fp_mask;   /* bit i set => ARM64 V(i) callee-saved reg used (bits 8..15) */
    bool owns_mem;
} ZeusRegAlloc;

/* Bitmask of standard C math functions safe to lower inline (not redefined in TU):
 * bit 0: fabs,  bit 1: fabsf,  bit 2: sqrt,   bit 3: sqrtf,
 * bit 4: abs,   bit 5: labs,   bit 6: llabs,
 * bit 7: floor, bit 8: floorf, bit 9: ceil,   bit 10: ceilf,
 * bit 11: trunc, bit 12: truncf, bit 13: round, bit 14: roundf */
uint16_t zeus_compute_inline_math_mask(const ZeusIrModule *mod, ZeusOptLevel opt_level);

/* Returns: 0 = not inlined, 1 = fabs/fabsf, 2 = sqrt/sqrtf, 3 = abs/labs/llabs,
 *          4 = floor/floorf, 5 = ceil/ceilf, 6 = trunc/truncf, 7 = round/roundf */
int zeus_match_inline_math_call(const ZeusIrFunc *fn, const ZeusIrInst *ins,
                               const ZeusTarget *target, uint16_t inline_math_mask);

bool zeus_regalloc_arm64(const ZeusIrFunc *fn, const ZeusTarget *target,
                        uint16_t inline_math_mask, ZeusArena *scratch, ZeusRegAlloc *out);
bool zeus_regalloc_x86_64(const ZeusIrFunc *fn, const ZeusTarget *target,
                         uint16_t inline_math_mask, ZeusArena *scratch, ZeusRegAlloc *out);
bool zeus_regalloc_rv64(const ZeusIrFunc *fn, const ZeusTarget *target,
                       uint16_t inline_math_mask, ZeusArena *scratch, ZeusRegAlloc *out);
bool zeus_regalloc_verify(const ZeusIrFunc *fn, const ZeusTarget *target,
                          uint16_t inline_math_mask, const ZeusRegAlloc *ra,
                          ZeusDiagList *diags);
void zeus_regalloc_free(ZeusRegAlloc *ra);

#endif /* ZEUS_REGALLOC_H */
