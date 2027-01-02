#include "backend/regalloc.h"
#include "core/zeus_core.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ARM64 allocatable registers (x18 reserved; x0..x1 ABI/X0-peephole; x9..x11,x16..x17 scratch) */
static const uint8_t k_gp_caller[] = {12u, 13u, 14u, 15u};
static const uint8_t k_gp_callee[] = {19u, 20u, 21u, 22u, 23u, 24u, 25u, 26u, 27u, 28u};
static const uint8_t k_fp_caller[] = {
    16u, 17u, 18u, 19u, 20u, 21u, 22u, 23u, 24u, 25u, 26u, 27u, 28u, 29u, 30u, 31u
};
static const uint8_t k_fp_callee[] = {8u, 9u, 10u, 11u, 12u, 13u, 14u, 15u};

typedef struct Interval {
    uint32_t inst_id;
    uint32_t start;
    uint32_t end;
    uint32_t hole_start; /* Intra-block dead hole [hole_start, hole_end] if hole_start < hole_end */
    uint32_t hole_end;
    uint32_t weight;
    uint32_t hint_val;   /* Preferred already-allocated interval to share reg with (PHI hinting) */
    bool crosses_call;
    bool no_abi_regs;
    bool is_fp;
    bool is_vec;
    bool is_remat;
    bool is_cold_only;
    uint8_t max_loop_depth;
    int8_t reg;
} Interval;

static void bitset_set(uint64_t *bits, uint32_t idx) {
    bits[idx >> 6] |= (UINT64_C(1) << (idx & 63u));
}

static bool bitset_test(const uint64_t *bits, uint32_t idx) {
    return (bits[idx >> 6] & (UINT64_C(1) << (idx & 63u))) != 0u;
}

typedef struct SpillHeapNode {
    uint32_t end;
    uint32_t slot;
} SpillHeapNode;

static inline bool spill_heap_less(SpillHeapNode a, SpillHeapNode b) {
    return a.end < b.end || (a.end == b.end && a.slot < b.slot);
}

typedef struct ValBlockLiveCache {
    const uint64_t *live_in;
    const uint64_t *live_out;
    uint32_t nb;
    uint32_t words;
    uint32_t bwords;
    uint32_t g_cnt;
    uint64_t **val_in;
    uint64_t **val_out;
    ZeusArena *ar;
} ValBlockLiveCache;

static void val_live_ensure(ValBlockLiveCache *vc, uint32_t g) {
    if (vc->val_in[g] != NULL) { return; }
    uint64_t *mem = ZEUS_ARENA_NEW_ARRAY(vc->ar, uint64_t, (size_t)vc->bwords * 2u);
    uint64_t *vin = mem;
    uint64_t *vout = mem + vc->bwords;
    uint32_t widx = g >> 6;
    uint64_t wbit = UINT64_C(1) << (g & 63u);
    for (uint32_t x = 0u; x < vc->nb; x++) {
        size_t off = (size_t)x * vc->words + widx;
        if ((vc->live_in[off] & wbit) != 0u) {
            vin[x >> 6] |= (UINT64_C(1) << (x & 63u));
        }
        if ((vc->live_out[off] & wbit) != 0u) {
            vout[x >> 6] |= (UINT64_C(1) << (x & 63u));
        }
    }
    vc->val_in[g] = vin;
    vc->val_out[g] = vout;
}

static bool val_live_blocks_conflict(ValBlockLiveCache *vc, uint32_t g1, uint32_t g2) {
    val_live_ensure(vc, g1);
    val_live_ensure(vc, g2);
    const uint64_t *in1 = vc->val_in[g1];
    const uint64_t *out1 = vc->val_out[g1];
    const uint64_t *in2 = vc->val_in[g2];
    const uint64_t *out2 = vc->val_out[g2];
    for (uint32_t w = 0u; w < vc->bwords; w++) {
        if (((in1[w] & in2[w]) | (out1[w] & out2[w])) != 0u) {
            return true;
        }
    }
    return false;
}

static void coalesce_class_splice(uint32_t *class_head, uint32_t *class_tail,
                                  uint32_t *class_next, uint32_t *class_size,
                                  uint32_t src_r, uint32_t dst_r) {
    if (class_head[src_r] == ZEUS_IR_NONE) { return; }
    if (class_head[dst_r] == ZEUS_IR_NONE) {
        class_head[dst_r] = class_head[src_r];
        class_tail[dst_r] = class_tail[src_r];
    } else {
        class_next[class_tail[dst_r]] = class_head[src_r];
        class_tail[dst_r] = class_tail[src_r];
    }
    class_size[dst_r] += class_size[src_r];
    class_head[src_r] = ZEUS_IR_NONE;
    class_tail[src_r] = ZEUS_IR_NONE;
    class_size[src_r] = 0u;
}

static bool arm64_val_already_zext64(const ZeusIrFunc *fn, uint32_t id, ZeusIrType src_ty,
                                     uint32_t *vis, uint32_t vis_cnt) {
    if (id >= fn->inst_count) { return false; }
    for (uint32_t i = 0u; i < vis_cnt; i++) {
        if (vis[i] == id) { return true; }
    }
    const ZeusIrInst *ins = &fn->insts[id];
    if (ins->op == IR_LOAD &&
        (ins->type == IR_I8 || ins->type == IR_I16 || ins->type == IR_I32)) {
        return true;
    }
    if (src_ty == IR_I16 && ins->type == IR_I16 && ins->op == IR_BSWAP) {
        return true;
    }
    if (src_ty == IR_I32 && ins->type == IR_I32) {
        switch (ins->op) {
            case IR_ADD:
            case IR_SUB:
            case IR_MUL:
            case IR_UMULH:
            case IR_SMULH:
            case IR_SDIV:
            case IR_UDIV:
            case IR_SREM:
            case IR_UREM:
            case IR_AND:
            case IR_OR:
            case IR_XOR:
            case IR_SHL:
            case IR_LSHR:
            case IR_ASHR:
            case IR_ROTR:
            case IR_ICMP:
            case IR_FCMP:
            case IR_SELECT:
            case IR_SEXT:
            case IR_ZEXT:
            case IR_TRUNC:
            case IR_CLZ:
            case IR_CTZ:
            case IR_POPCNT:
            case IR_BSWAP:
            case IR_CRC32:
            case IR_FPTOSI:
            case IR_FPTOUI:
                return true;
            default:
                break;
        }
    }
    uint64_t max_v = (src_ty == IR_I8) ? 0xffu : ((src_ty == IR_I16) ? 0xffffu : UINT32_MAX);
    if (ins->op == IR_CONST_I && ins->imm_u64 <= max_v) {
        return true;
    }
    if (ins->op == IR_PHI && ins->arg_count > 0u && vis_cnt < 6u) {
        vis[vis_cnt] = id;
        for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
            uint32_t pv = fn->arg_pool[ins->arg_start + k + 1u];
            if (!arm64_val_already_zext64(fn, pv, src_ty, vis, vis_cnt + 1u)) {
                return false;
            }
        }
        return true;
    }
    return false;
}

static uint32_t arm64_noop_alias(const ZeusIrFunc *fn, uint32_t v) {
    for (uint32_t guard = 0u; guard < 16u && v < fn->inst_count; guard++) {
        const ZeusIrInst *ins = &fn->insts[v];
        if (((ins->op == IR_PTRTOINT && ins->type == IR_I64 &&
              ins->a < fn->inst_count && fn->insts[ins->a].type == IR_PTR) ||
             (ins->op == IR_INTTOPTR && ins->type == IR_PTR &&
              ins->a < fn->inst_count && fn->insts[ins->a].type == IR_I64)) &&
            fn->insts[ins->a].op != IR_ALLOCA) {
            v = ins->a;
            continue;
        }
        /* ARM64 LDRB/LDRH/LDR W (and PHI cycles of them) already zero-extend all 64 bits */
        if (ins->op == IR_ZEXT && ins->a < fn->inst_count &&
            (fn->insts[ins->a].type == IR_I8 || fn->insts[ins->a].type == IR_I16 ||
             fn->insts[ins->a].type == IR_I32)) {
            uint32_t vis[6];
            if (arm64_val_already_zext64(fn, ins->a, fn->insts[ins->a].type, vis, 0u)) {
                v = ins->a;
                continue;
            }
        }
        break;
    }
    return v;
}

static bool is_single_inst_imm64(uint64_t val, bool is64) {
    if (!is64) {
        uint32_t v32 = (uint32_t)val;
        if (v32 <= 0xffffu || (~v32) <= 0xffffu || (v32 & 0xffffu) == 0u) {
            return true;
        }
    }
    if (val == 0u || val == UINT64_MAX) { return true; }
    /* Single 16-bit MOVZ or MOVN chunk */
    for (uint32_t hw = 0u; hw < 4u; hw++) {
        uint64_t mask = UINT64_C(0xffff) << (hw * 16u);
        if ((val & ~mask) == 0u || ((~val) & ~mask) == 0u) {
            return true;
        }
    }
    /* Single contiguous or wrapped bitmask run (1-instruction ORR Xd, XZR, #imm,
     * and folds directly into AND/ORR/EOR/TST with zero materialization!) */
    uint64_t tmp = val;
    while ((tmp & 1u) == 0u) { tmp >>= 1; }
    while ((tmp & 1u) != 0u) { tmp >>= 1; }
    if (tmp == 0u) { return true; }
    tmp = ~val;
    while ((tmp & 1u) == 0u) { tmp >>= 1; }
    while ((tmp & 1u) != 0u) { tmp >>= 1; }
    return tmp == 0u;
}

static bool is_allocatable_val(const ZeusIrFunc *fn, uint32_t id) {
    if (id >= fn->inst_count) { return false; }
    if (arm64_noop_alias(fn, id) != id) { return false; }
    const ZeusIrInst *ins = &fn->insts[id];
    if (ins->block_id == ZEUS_IR_NONE || ins->type == IR_VOID || ins->op == IR_ALLOCA) {
        return false;
    }
    /* 1-instruction MOVZ/MOVN/ORR-bitmask integer constants are rematerialized on demand
     * (and fold directly into immediate ALU/AND/ORR/EOR/TST operands with 0 instructions),
     * never hogging registers or spilling to stack. */
    if (ins->op == IR_CONST_I &&
        is_single_inst_imm64(ins->imm_u64, ins->type == IR_I64 || ins->type == IR_PTR)) {
        return false;
    }
    return true;
}

static bool arm64_val_is_zext(const ZeusIrFunc *fn, uint32_t id) {
    if (id >= fn->inst_count) { return false; }
    const ZeusIrInst *ins = &fn->insts[id];
    if (ins->op == IR_LOAD || ins->op == IR_TRUNC) {
        return ins->type == IR_I8 || ins->type == IR_I16 || ins->type == IR_I32;
    }
    if (ins->type != IR_I32) { return false; }
    switch (ins->op) {
        case IR_ADD:
        case IR_SUB:
        case IR_MUL:
        case IR_UMULH:
        case IR_SMULH:
        case IR_SDIV:
        case IR_UDIV:
        case IR_SREM:
        case IR_UREM:
        case IR_AND:
        case IR_OR:
        case IR_XOR:
        case IR_SHL:
        case IR_LSHR:
        case IR_ASHR:
        case IR_ROTR:
        case IR_NEG:
        case IR_NOT:
        case IR_CLZ:
        case IR_CTZ:
        case IR_BSWAP:
        case IR_CRC32:
        case IR_POPCNT:
        case IR_ICMP:
        case IR_FCMP:
        case IR_SELECT:
        case IR_ZEXT:
        case IR_SEXT:
        case IR_FPTOSI:
        case IR_FPTOUI:
            return true;
        default:
            return false;
    }
}

static uint32_t coalesce_root(const uint32_t *coalesced_to, uint32_t v) {
    while (coalesced_to[v] != ZEUS_IR_NONE) {
        v = coalesced_to[v];
    }
    return v;
}

static uint32_t sat_add_u32(uint32_t a, uint32_t b) {
    uint32_t lim = UINT32_MAX / 2u;
    if (a >= lim || b >= lim - a) { return lim; }
    return a + b;
}

static uint32_t ctz64_c11(uint64_t x) {
    /* Portable strict ISO C11 trailing-zero count via 64-bit De Bruijn sequence */
    static const uint8_t k_debruijn[64] = {
        0u,  1u,  2u,  53u, 3u,  7u,  54u, 27u, 4u,  38u, 41u, 8u,  34u, 55u, 48u, 28u,
        62u, 5u,  39u, 46u, 44u, 42u, 22u, 9u,  24u, 35u, 59u, 56u, 49u, 18u, 29u, 11u,
        63u, 52u, 6u,  26u, 37u, 40u, 33u, 47u, 61u, 45u, 43u, 21u, 23u, 58u, 17u, 10u,
        51u, 25u, 36u, 32u, 60u, 20u, 57u, 16u, 50u, 31u, 19u, 15u, 30u, 14u, 13u, 12u
    };
    uint64_t lsb = x & (0u - x);
    return (uint32_t)k_debruijn[(lsb * UINT64_C(0x022fdd63cc95386d)) >> 58];
}

static void add_use_bit_g(uint32_t ninst, const uint32_t *alias, const uint32_t *val_to_g,
                          uint64_t *use_bits, const uint64_t *def_bits, uint32_t v) {
    if (v < ninst) {
        v = alias[v];
        uint32_t gid = val_to_g[v];
        if (gid != ZEUS_IR_NONE && !bitset_test(def_bits, gid)) {
            bitset_set(use_bits, gid);
        }
    }
}

static void extend_end(Interval *iv, uint32_t pos) {
    if (pos > iv->end) { iv->end = pos; }
}

static void extend_range(Interval *iv, uint32_t s, uint32_t e) {
    if (s < iv->start) { iv->start = s; }
    if (e > iv->end) { iv->end = e; }
}

static int cmp_interval_start(const void *a, const void *b) {
    const Interval *ia = *(const Interval *const *)a;
    const Interval *ib = *(const Interval *const *)b;
    if (ia->start != ib->start) { return ia->start < ib->start ? -1 : 1; }
    if (ia->end != ib->end) { return ia->end < ib->end ? -1 : 1; }
    return ia->inst_id < ib->inst_id ? -1 : 1;
}

static void linear_scan_class(Interval **list, uint32_t count,
                              const Interval *all_ivs, uint32_t ninst,
                              const uint8_t *caller_regs, uint32_t caller_cnt,
                              const uint8_t *abi_regs, uint32_t abi_cnt,
                              const uint8_t *callee_regs, uint32_t callee_cnt,
                              uint32_t *out_callee_mask) {
    if (count == 0u) { return; }
    if (count <= 32u) {
        /* Insertion sort is much faster than qsort for typical small functions */
        for (uint32_t i = 1u; i < count; i++) {
            Interval *key = list[i];
            uint32_t j = i;
            while (j > 0u &&
                   (list[j - 1u]->start > key->start ||
                    (list[j - 1u]->start == key->start && list[j - 1u]->end > key->end))) {
                list[j] = list[j - 1u];
                j--;
            }
            list[j] = key;
        }
    } else {
        qsort(list, count, sizeof(Interval *), cmp_interval_start);
    }

    Interval *active[64];
    uint32_t active_cnt = 0u;
    uint32_t in_use_mask = 0u;
    uint8_t reg_refcnt[32];
    memset(reg_refcnt, 0, sizeof(reg_refcnt));
    uint32_t caller_pool_mask = 0u;
    uint32_t callee_pool_mask = 0u;
    uint32_t abi_pool_mask = 0u;
    for (uint32_t i = 0u; i < caller_cnt; i++) {
        caller_pool_mask |= (1u << caller_regs[i]);
    }
    for (uint32_t i = 0u; i < callee_cnt; i++) {
        callee_pool_mask |= (1u << callee_regs[i]);
    }
    for (uint32_t i = 0u; i < abi_cnt; i++) {
        abi_pool_mask |= (1u << abi_regs[i]);
    }

    for (uint32_t i = 0u; i < count; i++) {
        Interval *cur = list[i];

        /* Expire intervals whose end <= cur->start */
        uint32_t w = 0u;
        for (uint32_t j = 0u; j < active_cnt; j++) {
            if (active[j]->end <= cur->start) {
                uint32_t r = (uint32_t)active[j]->reg;
                if (reg_refcnt[r] > 0u) { reg_refcnt[r]--; }
                if (reg_refcnt[r] == 0u) {
                    in_use_mask &= ~(1u << r);
                }
            } else {
                active[w++] = active[j];
            }
        }
        active_cnt = w;

        /* Pick free register: honor PHI hint first if free & legal, then caller -> abi -> callee */
        int8_t chosen = -1;
        if (all_ivs != NULL && cur->hint_val < ninst) {
            int8_t hr = all_ivs[cur->hint_val].reg;
            if (hr >= 0 && (in_use_mask & (1u << (uint32_t)hr)) == 0u) {
                uint32_t hbit = (1u << (uint32_t)hr);
                bool legal = false;
                if (!cur->crosses_call) {
                    if ((caller_pool_mask & hbit) != 0u) { legal = true; }
                    else if (!cur->no_abi_regs && (abi_pool_mask & hbit) != 0u) { legal = true; }
                    else if (!cur->is_vec && (callee_pool_mask & hbit) != 0u &&
                             (*out_callee_mask & hbit) != 0u) {
                        legal = true;
                    }
                } else if (!cur->is_vec && (callee_pool_mask & hbit) != 0u) {
                    legal = true;
                }
                if (legal) { chosen = hr; }
            }
        }
        if (chosen < 0 && !cur->crosses_call) {
            for (uint32_t r = 0u; r < caller_cnt; r++) {
                if ((in_use_mask & (1u << caller_regs[r])) == 0u) {
                    chosen = (int8_t)caller_regs[r];
                    break;
                }
            }
            if (chosen < 0 && !cur->no_abi_regs) {
                for (uint32_t r = 0u; r < abi_cnt; r++) {
                    if ((in_use_mask & (1u << abi_regs[r])) == 0u) {
                        chosen = (int8_t)abi_regs[r];
                        break;
                    }
                }
            }
        }
        if (chosen < 0 && !cur->is_vec) {
            for (uint32_t r = 0u; r < callee_cnt; r++) {
                if ((in_use_mask & (1u << callee_regs[r])) == 0u) {
                    chosen = (int8_t)callee_regs[r];
                    break;
                }
            }
        }

        /* Lifetime-hole borrowing: if no free reg, check if cur fits entirely inside
         * an active interval's guaranteed-dead hole [hole_start, hole_end)! */
        if (chosen < 0 && active_cnt < 64u) {
            for (uint32_t j = 0u; j < active_cnt; j++) {
                Interval *owner = active[j];
                if (owner->hole_start >= owner->hole_end) { continue; }
                if (cur->start < owner->hole_start || cur->end >= owner->hole_end) { continue; }
                uint32_t r = (uint32_t)owner->reg;
                if (reg_refcnt[r] != 1u) { continue; }
                bool reg_is_callee = (callee_pool_mask & (1u << r)) != 0u;
                bool reg_is_abi = (abi_pool_mask & (1u << r)) != 0u;
                if (cur->crosses_call && !reg_is_callee) { continue; }
                if (cur->is_vec && reg_is_callee) { continue; }
                if (cur->no_abi_regs && reg_is_abi) { continue; }
                chosen = (int8_t)r;
                break;
            }
        }

        if (chosen >= 0 && active_cnt < 64u) {
            cur->reg = chosen;
            in_use_mask |= (1u << (uint32_t)chosen);
            reg_refcnt[(uint32_t)chosen]++;
            if ((callee_pool_mask & (1u << (uint32_t)chosen)) != 0u) {
                *out_callee_mask |= (1u << (uint32_t)chosen);
            }
            active[active_cnt++] = cur;
        } else {
            /* Bounded spill-density heuristic: prefers evicting long-spanning low-use
             * intervals over short high-density temporaries, while clamping span to [8, 64]
             * so hot VM/loop-carried registers (weight > 8x temp) are never evicted, and
             * rematerializable constants/addresses NEVER evict real variables. */
            int victim = -1;
            /* Prefer spilling rematerializable constants/addresses OR cold-only values over hot live values */
            for (uint32_t j = 0u; j < active_cnt; j++) {
                if (!active[j]->is_remat && !(active[j]->is_cold_only && !cur->is_cold_only)) { continue; }
                if (reg_refcnt[(uint32_t)active[j]->reg] != 1u) { continue; }
                bool reg_is_callee = (callee_pool_mask & (1u << (uint32_t)active[j]->reg)) != 0u;
                bool reg_is_abi = (abi_pool_mask & (1u << (uint32_t)active[j]->reg)) != 0u;
                if (cur->crosses_call && !reg_is_callee) { continue; }
                if (cur->is_vec && reg_is_callee) { continue; }
                if (cur->no_abi_regs && reg_is_abi) { continue; }
                /* Rematerializing a constant/address costs 0 stack traffic (no str+ldr spill),
                 * so evict it whenever the incoming real variable has >= loop depth & weight! */
                bool evict_remat = (!cur->is_remat && active[j]->is_remat &&
                                    cur->max_loop_depth >= active[j]->max_loop_depth &&
                                    active[j]->weight <= cur->weight);
                if (evict_remat ||
                    (!cur->is_remat && (uint64_t)active[j]->weight * 2u < (uint64_t)cur->weight) ||
                    (cur->is_remat && active[j]->weight < cur->weight)) {
                    cur->reg = active[j]->reg;
                    active[j]->reg = -1;
                    active[j] = cur;
                    chosen = cur->reg;
                    break;
                }
            }
            if (chosen >= 0) {
                if ((callee_pool_mask & (1u << (uint32_t)cur->reg)) != 0u) {
                    *out_callee_mask |= (1u << (uint32_t)cur->reg);
                }
                continue;
            }

            /* Campaign 16 P4: On wide-register targets (ARM64, pool_sz > 12), use a wider
             * [4, 128] span clamp so short 2..8-insn scratch temporaries (high use density)
             * do not spill in favor of 200+-insn low-density intervals, while preserving
             * inner-loop priority and x86_64 scarce-callee protection. */
            uint32_t pool_sz = caller_cnt + abi_cnt + callee_cnt;
            uint64_t span_lo = (pool_sz <= 12u) ? 8u : 4u;
            uint64_t span_hi = (pool_sz <= 12u) ? 64u : 128u;
            uint64_t best_w = (uint64_t)cur->weight;
            uint64_t best_span = (cur->end > cur->start) ? (uint64_t)(cur->end - cur->start) : 1u;
            if (best_span < span_lo) { best_span = span_lo; }
            else if (best_span > span_hi) { best_span = span_hi; }
            uint32_t best_end = cur->end;
            for (uint32_t j = 0u; j < active_cnt; j++) {
                if (reg_refcnt[(uint32_t)active[j]->reg] != 1u) { continue; }
                if (cur->is_remat && !active[j]->is_remat) { continue; }
                if (cur->is_cold_only && !active[j]->is_cold_only && !active[j]->is_remat) { continue; }
                bool reg_is_callee = (callee_pool_mask & (1u << (uint32_t)active[j]->reg)) != 0u;
                bool reg_is_abi = (abi_pool_mask & (1u << (uint32_t)active[j]->reg)) != 0u;
                if (cur->crosses_call && !reg_is_callee) { continue; }
                if (cur->is_vec && reg_is_callee) { continue; }
                if (cur->no_abi_regs && reg_is_abi) { continue; }
                uint64_t aw = (uint64_t)active[j]->weight;
                /* Prioritize inner-loop live ranges over outer/non-loop ranges under spill pressure */
                if (cur->max_loop_depth > active[j]->max_loop_depth) {
                    aw = (aw + 1u) >> 1;
                } else if (active[j]->max_loop_depth > cur->max_loop_depth) {
                    aw = aw << 1;
                }
                uint64_t aspan = (active[j]->end > active[j]->start)
                                     ? (uint64_t)(active[j]->end - active[j]->start)
                                     : 1u;
                if (aspan < span_lo) { aspan = span_lo; }
                else if (aspan > span_hi) { aspan = span_hi; }
                uint64_t lhs = aw * best_span;
                uint64_t rhs = best_w * aspan;
                /* Protect call-crossing callee-saved intervals from being evicted by short
                 * non-call-crossing temporaries via 32x span amplification (crucial on x86_64
                 * AND in big ARM64 switch/interpreter loops where 4-insn case temporaries
                 * otherwise evict long-lived loop invariants like ctx/thread/code!). */
                if (!cur->crosses_call && active[j]->crosses_call && reg_is_callee) {
                    lhs = aw * span_hi;
                    rhs = best_w * span_hi;
                }
                if (lhs < rhs || (lhs == rhs && active[j]->end > best_end)) {
                    best_w = aw;
                    best_span = aspan;
                    best_end = active[j]->end;
                    victim = (int)j;
                }
            }
            if (victim >= 0) {
                cur->reg = active[victim]->reg;
                active[victim]->reg = -1;
                active[victim] = cur;
            } else {
                cur->reg = -1;
            }
        }
    }
}

static uint32_t x64_noop_alias(const ZeusIrFunc *fn, uint32_t v) {
    for (uint32_t depth = 0u; depth < 16u && v < fn->inst_count; depth++) {
        const ZeusIrInst *ins = &fn->insts[v];
        if ((ins->op == IR_PTRTOINT || ins->op == IR_INTTOPTR) && ins->a < fn->inst_count) {
            ZeusIrOp sop = (ZeusIrOp)fn->insts[ins->a].op;
            if (sop != IR_ALLOCA && sop != IR_CONST_I && sop != IR_CONST_F &&
                sop != IR_SYM_ADDR && sop != IR_GLOBAL_ADDR && sop != IR_TLS_ADDR && sop != IR_BLOCK_ADDR) {
                v = ins->a;
                continue;
            }
        }
        /* x86_64 movzbl/movzwl/movl and all 32-bit ALU ops already zero-extend all 64 bits */
        if (ins->op == IR_ZEXT && ins->a < fn->inst_count &&
            (fn->insts[ins->a].type == IR_I8 || fn->insts[ins->a].type == IR_I16 ||
             fn->insts[ins->a].type == IR_I32)) {
            uint32_t vis[6];
            if (arm64_val_already_zext64(fn, ins->a, fn->insts[ins->a].type, vis, 0u)) {
                ZeusIrOp sop = (ZeusIrOp)fn->insts[ins->a].op;
                if (sop != IR_ALLOCA && sop != IR_CONST_I && sop != IR_CONST_F &&
                    sop != IR_SYM_ADDR && sop != IR_GLOBAL_ADDR && sop != IR_TLS_ADDR && sop != IR_BLOCK_ADDR) {
                    v = ins->a;
                    continue;
                }
            }
        }
        break;
    }
    return v;
}

static bool is_allocatable_val_x64(const ZeusIrFunc *fn, uint32_t id) {
    if (id >= fn->inst_count) { return false; }
    if (x64_noop_alias(fn, id) != id) { return false; }
    const ZeusIrInst *ins = &fn->insts[id];
    if (ins->block_id == ZEUS_IR_NONE || ins->type == IR_VOID ||
        ins->op == IR_ALLOCA || ins->op == IR_NOP) {
        return false;
    }
    /* Small 32-bit integer constants (and NULL/imm32 inttoptr) fold directly into x86_64 immediates;
     * 64-bit movabsq constants (>32-bit) ARE allocatable so loops hoist them! */
    if (ins->op == IR_CONST_I) {
        int64_t sv = (int64_t)ins->imm_u64;
        if (ins->imm_u64 <= UINT32_MAX || (sv >= INT32_MIN && sv <= INT32_MAX)) {
            return false;
        }
    }
    if (ins->op == IR_INTTOPTR && ins->a < fn->inst_count && fn->insts[ins->a].op == IR_CONST_I) {
        uint64_t cv = fn->insts[ins->a].imm_u64;
        int64_t sv = (int64_t)cv;
        if (cv <= UINT32_MAX || (sv >= INT32_MIN && sv <= INT32_MAX)) {
            return false;
        }
    }
    return true;
}

uint16_t zeus_compute_inline_math_mask(const ZeusIrModule *mod, ZeusOptLevel opt_level) {
    if (mod == NULL || mod->target == NULL || opt_level < ZEUS_OPT_O1) {
        return 0u;
    }
    /* FABS and integer ABS never set errno on any OS; FSQRT never sets errno on macOS Darwin (MATH_ERREXCEPT)
     * or WASI/WASM32; IEEE-754 floor/ceil/trunc/round never set errno on any OS (ARM64 FRINTM/P/Z/A). */
    uint16_t mm = (uint16_t)((1u << 0) | (1u << 1) | (1u << 4) | (1u << 5) | (1u << 6));
    if (mod->target->os == ZEUS_OS_DARWIN || zeus_arch_is_wasm(mod->target->arch)) {
        mm |= (uint16_t)((1u << 2) | (1u << 3));
    }
    if (mod->target->arch == ZEUS_ARCH_ARM64) {
        mm |= (uint16_t)((1u << 7) | (1u << 8) | (1u << 9) | (1u << 10) |
                         (1u << 11) | (1u << 12) | (1u << 13) | (1u << 14));
    }
    for (const ZeusIrFunc *fn = mod->funcs; fn != NULL; fn = fn->next) {
        if (!fn->is_defined || fn->name.ptr == NULL) { continue; }
        if (strcmp(fn->name.ptr, "fabs") == 0) { mm &= (uint16_t)~(1u << 0); }
        else if (strcmp(fn->name.ptr, "fabsf") == 0) { mm &= (uint16_t)~(1u << 1); }
        else if (strcmp(fn->name.ptr, "sqrt") == 0) { mm &= (uint16_t)~(1u << 2); }
        else if (strcmp(fn->name.ptr, "sqrtf") == 0) { mm &= (uint16_t)~(1u << 3); }
        else if (strcmp(fn->name.ptr, "abs") == 0) { mm &= (uint16_t)~(1u << 4); }
        else if (strcmp(fn->name.ptr, "labs") == 0) { mm &= (uint16_t)~(1u << 5); }
        else if (strcmp(fn->name.ptr, "llabs") == 0) { mm &= (uint16_t)~(1u << 6); }
        else if (strcmp(fn->name.ptr, "floor") == 0) { mm &= (uint16_t)~(1u << 7); }
        else if (strcmp(fn->name.ptr, "floorf") == 0) { mm &= (uint16_t)~(1u << 8); }
        else if (strcmp(fn->name.ptr, "ceil") == 0) { mm &= (uint16_t)~(1u << 9); }
        else if (strcmp(fn->name.ptr, "ceilf") == 0) { mm &= (uint16_t)~(1u << 10); }
        else if (strcmp(fn->name.ptr, "trunc") == 0) { mm &= (uint16_t)~(1u << 11); }
        else if (strcmp(fn->name.ptr, "truncf") == 0) { mm &= (uint16_t)~(1u << 12); }
        else if (strcmp(fn->name.ptr, "round") == 0) { mm &= (uint16_t)~(1u << 13); }
        else if (strcmp(fn->name.ptr, "roundf") == 0) { mm &= (uint16_t)~(1u << 14); }
    }
    return mm;
}

int zeus_match_inline_math_call(const ZeusIrFunc *fn, const ZeusIrInst *ins,
                               const ZeusTarget *target, uint16_t inline_math_mask) {
    if (inline_math_mask == 0u || ins == NULL || ins->op != IR_CALL ||
        ins->sym.ptr == NULL || ins->arg_count != 1u || ins->call == NULL ||
        ins->call->is_variadic || ins->call->ret_abi.kind != ABI_SCALAR ||
        ins->call->arg_abis == NULL || ins->call->arg_abis[0].kind != ABI_SCALAR) {
        return 0;
    }
    uint32_t a0 = fn->arg_pool[ins->arg_start];
    if (a0 >= fn->inst_count || fn->insts[a0].type != ins->type) {
        return 0;
    }
    if (ins->type == IR_F64) {
        if ((inline_math_mask & (1u << 0)) != 0u && strcmp(ins->sym.ptr, "fabs") == 0) { return 1; }
        if ((inline_math_mask & (1u << 2)) != 0u && strcmp(ins->sym.ptr, "sqrt") == 0) { return 2; }
        if ((inline_math_mask & (1u << 7)) != 0u && strcmp(ins->sym.ptr, "floor") == 0) { return 4; }
        if ((inline_math_mask & (1u << 9)) != 0u && strcmp(ins->sym.ptr, "ceil") == 0) { return 5; }
        if ((inline_math_mask & (1u << 11)) != 0u && strcmp(ins->sym.ptr, "trunc") == 0) { return 6; }
        if ((inline_math_mask & (1u << 13)) != 0u && strcmp(ins->sym.ptr, "round") == 0) { return 7; }
    } else if (ins->type == IR_F32) {
        if ((inline_math_mask & (1u << 1)) != 0u && strcmp(ins->sym.ptr, "fabsf") == 0) { return 1; }
        if ((inline_math_mask & (1u << 3)) != 0u && strcmp(ins->sym.ptr, "sqrtf") == 0) { return 2; }
        if ((inline_math_mask & (1u << 8)) != 0u && strcmp(ins->sym.ptr, "floorf") == 0) { return 4; }
        if ((inline_math_mask & (1u << 10)) != 0u && strcmp(ins->sym.ptr, "ceilf") == 0) { return 5; }
        if ((inline_math_mask & (1u << 12)) != 0u && strcmp(ins->sym.ptr, "truncf") == 0) { return 6; }
        if ((inline_math_mask & (1u << 14)) != 0u && strcmp(ins->sym.ptr, "roundf") == 0) { return 7; }
    } else if (ins->type == IR_I32) {
        if ((inline_math_mask & (1u << 4)) != 0u && strcmp(ins->sym.ptr, "abs") == 0) { return 3; }
        if ((inline_math_mask & (1u << 5)) != 0u && target != NULL && target->long_size == 4u &&
            strcmp(ins->sym.ptr, "labs") == 0) {
            return 3;
        }
    } else if (ins->type == IR_I64) {
        if ((inline_math_mask & (1u << 5)) != 0u && (target == NULL || target->long_size == 8u) &&
            strcmp(ins->sym.ptr, "labs") == 0) {
            return 3;
        }
        if ((inline_math_mask & (1u << 6)) != 0u && strcmp(ins->sym.ptr, "llabs") == 0) { return 3; }
    }
    return 0;
}

typedef enum RaArch {
    RA_ARM64 = 0,
    RA_X86_64 = 1,
    RA_RV64 = 2
} RaArch;

static uint32_t rv64_noop_alias(const ZeusIrFunc *fn, uint32_t v) {
    for (uint32_t guard = 0u; guard < 16u && v < fn->inst_count; guard++) {
        const ZeusIrInst *ins = &fn->insts[v];
        if (((ins->op == IR_PTRTOINT && ins->type == IR_I64 &&
              ins->a < fn->inst_count && fn->insts[ins->a].type == IR_PTR) ||
             (ins->op == IR_INTTOPTR && ins->type == IR_PTR &&
              ins->a < fn->inst_count && fn->insts[ins->a].type == IR_I64)) &&
            fn->insts[ins->a].op != IR_ALLOCA) {
            v = ins->a;
            continue;
        }
        break;
    }
    return v;
}

static bool is_allocatable_val_rv64(const ZeusIrFunc *fn, uint32_t id) {
    if (id >= fn->inst_count) { return false; }
    if (rv64_noop_alias(fn, id) != id) { return false; }
    const ZeusIrInst *ins = &fn->insts[id];
    if (ins->block_id == ZEUS_IR_NONE || ins->type == IR_VOID || ins->op == IR_ALLOCA) {
        return false;
    }
    if (ins->op == IR_CONST_I) {
        int64_t sv = (int64_t)ins->imm_u64;
        if (sv >= -2048 && sv <= 2047) { return false; }
        if ((ins->imm_u64 & 0xfffu) == 0u &&
            sv >= -INT64_C(0x80000000) && sv <= INT64_C(0x7fffffff)) {
            return false;
        }
    }
    return true;
}

static bool regalloc_run(const ZeusIrFunc *fn, RaArch arch, const ZeusTarget *target,
                         uint16_t inline_math_mask, ZeusArena *scratch, ZeusRegAlloc *out) {
    ZEUS_ASSERT(fn != NULL && out != NULL);
    bool is_x64 = (arch == RA_X86_64);
    bool is_rv64 = (arch == RA_RV64);
    const ZeusTarget *x64_target = is_x64 ? target : NULL;
    memset(out, 0, sizeof(*out));
    uint32_t ninst = fn->inst_count;
    uint32_t nb = fn->block_count;
    out->inst_count = ninst;

    ZeusArena local_arena;
    ZeusArena *ar = scratch;
    if (ar == NULL) {
        zeus_arena_init(&local_arena, 32u * 1024u);
        ar = &local_arena;
        out->owns_mem = true;
        out->reg = (int8_t *)malloc(sizeof(int8_t) * (ninst > 0u ? ninst : 1u));
        out->is_fp = (uint8_t *)calloc(ninst > 0u ? ninst : 1u, 1u);
        out->spill_slot = (uint32_t *)malloc(sizeof(uint32_t) * (ninst > 0u ? ninst : 1u));
    } else {
        out->owns_mem = false;
        out->reg = ZEUS_ARENA_ALLOC_ARRAY(ar, int8_t, ninst > 0u ? ninst : 1u);
        out->is_fp = ZEUS_ARENA_ALLOC_ARRAY(ar, uint8_t, ninst > 0u ? ninst : 1u);
        out->spill_slot = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, ninst > 0u ? ninst : 1u);
    }
    if (out->reg == NULL || out->is_fp == NULL || out->spill_slot == NULL) {
        if (scratch == NULL) { zeus_arena_free(&local_arena); }
        zeus_regalloc_free(out);
        return false;
    }
    if (ninst > 0u) {
        memset(out->reg, 0xff, ninst);
        memset(out->spill_slot, 0xff, sizeof(uint32_t) * ninst);
        for (uint32_t i = 0u; i < ninst; i++) {
            ZeusIrType ity = fn->insts[i].type;
            out->is_fp[i] = (zeus_ir_type_is_float(ity) || zeus_ir_type_is_vec(ity)) ? 1u : 0u;
        }
    }
    if (ninst == 0u || nb == 0u) {
        if (scratch == NULL) { zeus_arena_free(&local_arena); }
        return true;
    }

    /* 1. Linearize instruction positions in block order (matching ARM64 emission order) */
    uint32_t *bb_start = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, nb);
    uint32_t *bb_end = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, nb);
    uint32_t *inst_pos = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, ninst);
    uint32_t *call_pos = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, ninst);
    uint32_t *call_id = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, ninst);
    uint32_t call_cnt = 0u;
    uint32_t phi_cnt = 0u;
    bool has_copy_or_cast = false;
    uint32_t cursor = 2u;

    for (uint32_t b = 0u; b < nb; b++) {
        bb_start[b] = cursor;
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            inst_pos[cur] = cursor;
            ZeusIrOp cop = fn->insts[cur].op;
            if ((cop == IR_CALL &&
                 zeus_match_inline_math_call(fn, &fn->insts[cur], target, inline_math_mask) == 0) ||
                cop == IR_TLS_ADDR) {
                call_pos[call_cnt] = cursor;
                call_id[call_cnt] = cur;
                call_cnt++;
            } else if (cop == IR_PHI) {
                phi_cnt++;
            } else if (cop == IR_COPY || cop == IR_PTRTOINT || cop == IR_INTTOPTR ||
                       cop == IR_ZEXT || cop == IR_VADD || cop == IR_VNEON) {
                has_copy_or_cast = true;
            }
            cursor += 2u;
        }
        bb_end[b] = cursor;
        cursor += 2u;
    }

    /* Precompute flat alias[] and allocable[] tables once in O(N) */
    uint32_t *alias = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, ninst);
    uint8_t *allocable = ZEUS_ARENA_ALLOC_ARRAY(ar, uint8_t, ninst);
    for (uint32_t i = 0u; i < ninst; i++) {
        ZeusIrOp iop = fn->insts[i].op;
        if (is_x64) {
            uint32_t a = (iop == IR_PTRTOINT || iop == IR_INTTOPTR || iop == IR_ZEXT)
                             ? x64_noop_alias(fn, i)
                             : i;
            alias[i] = a;
            allocable[i] = (a == i && is_allocatable_val_x64(fn, i)) ? 1u : 0u;
        } else if (is_rv64) {
            uint32_t a = (iop == IR_PTRTOINT || iop == IR_INTTOPTR)
                             ? rv64_noop_alias(fn, i)
                             : i;
            alias[i] = a;
            allocable[i] = (a == i && is_allocatable_val_rv64(fn, i)) ? 1u : 0u;
        } else {
            uint32_t a = (iop == IR_PTRTOINT || iop == IR_INTTOPTR || iop == IR_ZEXT)
                             ? arm64_noop_alias(fn, i)
                             : i;
            alias[i] = a;
            allocable[i] = (a == i && is_allocatable_val(fn, i)) ? 1u : 0u;
        }
    }

    /* 2. Fused single-pass: unused-call detection (call_cnt > 0) AND cross-block liveness
     *    compression (nb > 1) — avoids scanning the entire function twice! */
    uint8_t *is_global = (nb > 1u) ? ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, ninst) : NULL;
    if (call_cnt > 0u || nb > 1u) {
        uint8_t *has_use = (call_cnt > 0u) ? ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, ninst) : NULL;
        for (uint32_t b = 0u; b < nb; b++) {
            for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                 cur = fn->insts[cur].next_inst) {
                const ZeusIrInst *ins = &fn->insts[cur];
                if (ins->op == IR_PHI) {
                    if (is_global != NULL && alias[cur] == cur && allocable[cur]) {
                        is_global[cur] = 1u;
                    }
                    for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                        uint32_t pv = fn->arg_pool[ins->arg_start + k + 1u];
                        if (pv < ninst) {
                            uint32_t pval = alias[pv];
                            if (has_use != NULL) { has_use[pval] = 1u; }
                            if (is_global != NULL && alias[cur] == cur && allocable[pval]) {
                                is_global[pval] = 1u;
                            }
                        }
                    }
                    continue;
                }
                bool chk_g = (is_global != NULL && alias[cur] == cur);
                if (ins->op == IR_CALL) {
                    if (ins->sym.ptr == NULL && ins->a < ninst) {
                        uint32_t v = alias[ins->a];
                        if (has_use != NULL) { has_use[v] = 1u; }
                        if (chk_g && fn->insts[v].block_id != b && allocable[v]) { is_global[v] = 1u; }
                    }
                    if (ins->call_ret_ptr < ninst) {
                        uint32_t v = alias[ins->call_ret_ptr];
                        if (has_use != NULL) { has_use[v] = 1u; }
                        if (chk_g && fn->insts[v].block_id != b && allocable[v]) { is_global[v] = 1u; }
                    }
                    for (uint32_t k = 0u; k < ins->arg_count; k++) {
                        uint32_t av = fn->arg_pool[ins->arg_start + k];
                        if (av < ninst) {
                            uint32_t v = alias[av];
                            if (has_use != NULL) { has_use[v] = 1u; }
                            if (chk_g && fn->insts[v].block_id != b && allocable[v]) { is_global[v] = 1u; }
                        }
                    }
                } else if (ins->op == IR_BR || ins->op == IR_SWITCH ||
                           ins->op == IR_INDIRECT_BR || ins->op == IR_RET) {
                    if (ins->a < ninst) {
                        uint32_t v = alias[ins->a];
                        if (has_use != NULL) { has_use[v] = 1u; }
                        if (chk_g && fn->insts[v].block_id != b && allocable[v]) { is_global[v] = 1u; }
                    }
                } else if (ins->op != IR_JMP && ins->op != IR_ALLOCA && ins->op != IR_ARG &&
                           ins->op != IR_SRET_PTR &&
                           ins->op != IR_CONST_I && ins->op != IR_CONST_F &&
                           ins->op != IR_SYM_ADDR && ins->op != IR_GLOBAL_ADDR &&
                           ins->op != IR_TLS_ADDR &&
                           ins->op != IR_BLOCK_ADDR) {
                    if (ins->a < ninst) {
                        uint32_t v = alias[ins->a];
                        if (has_use != NULL) { has_use[v] = 1u; }
                        if (chk_g && fn->insts[v].block_id != b && allocable[v]) { is_global[v] = 1u; }
                    }
                    if (ins->b < ninst) {
                        uint32_t v = alias[ins->b];
                        if (has_use != NULL) { has_use[v] = 1u; }
                        if (chk_g && fn->insts[v].block_id != b && allocable[v]) { is_global[v] = 1u; }
                    }
                    if (ins->c < ninst) {
                        uint32_t v = alias[ins->c];
                        if (has_use != NULL) { has_use[v] = 1u; }
                        if (chk_g && fn->insts[v].block_id != b && allocable[v]) { is_global[v] = 1u; }
                    }
                }
            }
        }
        if (has_use != NULL) {
            for (uint32_t ci = 0u; ci < call_cnt; ci++) {
                uint32_t cid = call_id[ci];
                const ZeusIrInst *cins = &fn->insts[cid];
                if (cins->op != IR_CALL) { continue; }
                if (cins->call->ret_abi.kind == ABI_SCALAR && cins->type != IR_VOID && !has_use[cid]) {
                    allocable[cid] = 0u;
                    if (is_global != NULL) { is_global[cid] = 0u; }
                }
            }
        }
    }

    uint32_t *val_to_g = NULL;
    uint32_t *g_to_val = NULL;
    uint32_t g_cnt = 0u;
    if (is_global != NULL) {
        val_to_g = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, ninst);
        g_to_val = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, ninst);
        for (uint32_t i = 0u; i < ninst; i++) {
            if (is_global[i]) {
                val_to_g[i] = g_cnt;
                g_to_val[g_cnt] = i;
                g_cnt++;
            } else {
                val_to_g[i] = ZEUS_IR_NONE;
            }
        }
    }

    uint32_t words = (g_cnt + 63u) / 64u;
    uint64_t *use_s = NULL;
    uint64_t *def_s = NULL;
    uint64_t *live_in = NULL;
    uint64_t *live_out = NULL;
    uint64_t *phi_def = NULL;

    if (g_cnt > 0u) {
        size_t total_words = (size_t)nb * (size_t)words;
        use_s = ZEUS_ARENA_NEW_ARRAY(ar, uint64_t, total_words);
        def_s = ZEUS_ARENA_NEW_ARRAY(ar, uint64_t, total_words);
        live_in = ZEUS_ARENA_NEW_ARRAY(ar, uint64_t, total_words);
        live_out = ZEUS_ARENA_NEW_ARRAY(ar, uint64_t, total_words);
        phi_def = ZEUS_ARENA_NEW_ARRAY(ar, uint64_t, total_words);

        for (uint32_t b = 0u; b < nb; b++) {
            uint64_t *ub = use_s + (size_t)b * words;
            uint64_t *db = def_s + (size_t)b * words;
            uint64_t *pb = phi_def + (size_t)b * words;

            for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                 cur = fn->insts[cur].next_inst) {
                if (alias[cur] != cur) { continue; }
                const ZeusIrInst *ins = &fn->insts[cur];
                if (ins->op == IR_PHI) {
                    uint32_t gcur = val_to_g[cur];
                    if (gcur != ZEUS_IR_NONE) {
                        bitset_set(pb, gcur);
                        bitset_set(db, gcur);
                    }
                    /* PHI incoming values are live-out of their respective predecessors */
                    for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                        uint32_t pbb = fn->arg_pool[ins->arg_start + k];
                        uint32_t pv = fn->arg_pool[ins->arg_start + k + 1u];
                        if (pbb < nb && pv < ninst) {
                            uint32_t pval = alias[pv];
                            if (val_to_g[pval] != ZEUS_IR_NONE) {
                                bitset_set(live_out + (size_t)pbb * words, val_to_g[pval]);
                            }
                        }
                    }
                    continue;
                }
                if (ins->op == IR_CALL) {
                    if (ins->sym.ptr == NULL) { add_use_bit_g(ninst, alias, val_to_g, ub, db, ins->a); }
                    if (ins->call_ret_ptr != ZEUS_IR_NONE) {
                        add_use_bit_g(ninst, alias, val_to_g, ub, db, ins->call_ret_ptr);
                    }
                    for (uint32_t k = 0u; k < ins->arg_count; k++) {
                        add_use_bit_g(ninst, alias, val_to_g, ub, db, fn->arg_pool[ins->arg_start + k]);
                    }
                } else if (ins->op == IR_BR || ins->op == IR_SWITCH ||
                           ins->op == IR_INDIRECT_BR || ins->op == IR_RET) {
                    add_use_bit_g(ninst, alias, val_to_g, ub, db, ins->a);
                } else if (ins->op != IR_JMP && ins->op != IR_ALLOCA && ins->op != IR_ARG &&
                           ins->op != IR_SRET_PTR &&
                           ins->op != IR_CONST_I && ins->op != IR_CONST_F &&
                           ins->op != IR_SYM_ADDR && ins->op != IR_GLOBAL_ADDR &&
                           ins->op != IR_TLS_ADDR &&
                           ins->op != IR_BLOCK_ADDR) {
                    add_use_bit_g(ninst, alias, val_to_g, ub, db, ins->a);
                    add_use_bit_g(ninst, alias, val_to_g, ub, db, ins->b);
                    add_use_bit_g(ninst, alias, val_to_g, ub, db, ins->c);
                }
                if (val_to_g[cur] != ZEUS_IR_NONE) {
                    bitset_set(db, val_to_g[cur]);
                }
            }
        }

        if (nb <= 16u) {
            /* Fast zero-CSR fixpoint loop for small CFGs (<=16 blocks) */
            bool changed = true;
            while (changed) {
                changed = false;
                for (uint32_t bi = nb; bi > 0u; bi--) {
                    uint32_t b = bi - 1u;
                    uint32_t last = fn->blocks[b].last_inst;
                    if (last == ZEUS_IR_NONE) { continue; }
                    uint64_t *lo = live_out + (size_t)b * words;
                    uint64_t *li = live_in + (size_t)b * words;
                    const uint64_t *ub = use_s + (size_t)b * words;
                    const uint64_t *db = def_s + (size_t)b * words;
                    const ZeusIrInst *term = &fn->insts[last];
                    if (term->op == IR_SWITCH || term->op == IR_INDIRECT_BR) {
                        uint32_t ns = (term->op == IR_SWITCH) ? (1u + term->arg_count) : term->arg_count;
                        for (uint32_t s = 0u; s < ns; s++) {
                            uint32_t sb = (term->op == IR_INDIRECT_BR)
                                              ? fn->arg_pool[term->arg_start + s]
                                              : (s == 0u ? term->b : fn->arg_pool[term->arg_start + s - 1u]);
                            const uint64_t *s_in = live_in + (size_t)sb * words;
                            const uint64_t *s_phi = phi_def + (size_t)sb * words;
                            for (uint32_t w = 0u; w < words; w++) {
                                uint64_t add = s_in[w] & ~s_phi[w];
                                if ((lo[w] | add) != lo[w]) { lo[w] |= add; changed = true; }
                            }
                        }
                    } else {
                        uint32_t succs[2];
                        uint32_t ns = 0u;
                        if (term->op == IR_JMP) { succs[ns++] = term->a; }
                        else if (term->op == IR_BR) {
                            succs[ns++] = term->b;
                            if (term->c != term->b) { succs[ns++] = term->c; }
                        }
                        for (uint32_t s = 0u; s < ns; s++) {
                            uint32_t sb = succs[s];
                            const uint64_t *s_in = live_in + (size_t)sb * words;
                            const uint64_t *s_phi = phi_def + (size_t)sb * words;
                            for (uint32_t w = 0u; w < words; w++) {
                                uint64_t add = s_in[w] & ~s_phi[w];
                                if ((lo[w] | add) != lo[w]) { lo[w] |= add; changed = true; }
                            }
                        }
                    }
                    for (uint32_t w = 0u; w < words; w++) {
                        uint64_t next_in = ub[w] | (lo[w] & ~db[w]);
                        if (next_in != li[w]) { li[w] = next_in; changed = true; }
                    }
                }
            }
        } else {
        /* Build compact predecessor CSR for reverse-worklist liveness convergence
         * (skips unchanged blocks on giant switch dispatchers like sqlite3VdbeExec!) */
        uint32_t *pred_cnt = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, nb);
        uint32_t total_edges = 0u;
        for (uint32_t b = 0u; b < nb; b++) {
            uint32_t last = fn->blocks[b].last_inst;
            if (last == ZEUS_IR_NONE) { continue; }
            const ZeusIrInst *term = &fn->insts[last];
            if (term->op == IR_JMP) {
                if (term->a < nb) { pred_cnt[term->a]++; total_edges++; }
            } else if (term->op == IR_BR) {
                if (term->b < nb) { pred_cnt[term->b]++; total_edges++; }
                if (term->c < nb && term->c != term->b) { pred_cnt[term->c]++; total_edges++; }
            } else if (term->op == IR_SWITCH) {
                if (term->b < nb) { pred_cnt[term->b]++; total_edges++; }
                for (uint32_t s = 0u; s < term->arg_count; s++) {
                    uint32_t sb = fn->arg_pool[term->arg_start + s];
                    if (sb < nb) { pred_cnt[sb]++; total_edges++; }
                }
            } else if (term->op == IR_INDIRECT_BR) {
                for (uint32_t s = 0u; s < term->arg_count; s++) {
                    uint32_t sb = fn->arg_pool[term->arg_start + s];
                    if (sb < nb) { pred_cnt[sb]++; total_edges++; }
                }
            }
        }
        uint32_t *pred_off = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, nb + 1u);
        uint32_t *pred_cur = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, nb);
        uint32_t *pred_data = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, total_edges > 0u ? total_edges : 1u);
        uint32_t psum = 0u;
        for (uint32_t b = 0u; b < nb; b++) {
            pred_off[b] = psum;
            pred_cur[b] = psum;
            psum += pred_cnt[b];
        }
        pred_off[nb] = psum;
        for (uint32_t b = 0u; b < nb; b++) {
            uint32_t last = fn->blocks[b].last_inst;
            if (last == ZEUS_IR_NONE) { continue; }
            const ZeusIrInst *term = &fn->insts[last];
            if (term->op == IR_JMP) {
                if (term->a < nb) { pred_data[pred_cur[term->a]++] = b; }
            } else if (term->op == IR_BR) {
                if (term->b < nb) { pred_data[pred_cur[term->b]++] = b; }
                if (term->c < nb && term->c != term->b) { pred_data[pred_cur[term->c]++] = b; }
            } else if (term->op == IR_SWITCH) {
                if (term->b < nb) { pred_data[pred_cur[term->b]++] = b; }
                for (uint32_t s = 0u; s < term->arg_count; s++) {
                    uint32_t sb = fn->arg_pool[term->arg_start + s];
                    if (sb < nb) { pred_data[pred_cur[sb]++] = b; }
                }
            } else if (term->op == IR_INDIRECT_BR) {
                for (uint32_t s = 0u; s < term->arg_count; s++) {
                    uint32_t sb = fn->arg_pool[term->arg_start + s];
                    if (sb < nb) { pred_data[pred_cur[sb]++] = b; }
                }
            }
        }

        /* Push-based reverse-worklist liveness convergence:
         * When block b's live_in changes, push ONLY (live_in[b] & ~phi_def[b]) into each
         * predecessor pb's live_out (O(E * words) instead of re-scanning all 190 switch
         * successors every time one case changes!). */
        uint32_t wl_cap = nb + 1u;
        uint32_t *wl = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, wl_cap);
        uint8_t *in_wl = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, nb);
        uint32_t wl_head = 0u, wl_tail = 0u;

        /* Seed initial live_in[b] = use_s[b] | (live_out[b] & ~def_s[b]) and push non-empty */
        for (uint32_t bi = nb; bi > 0u; bi--) {
            uint32_t b = bi - 1u;
            const uint64_t *lo = live_out + (size_t)b * words;
            uint64_t *li = live_in + (size_t)b * words;
            const uint64_t *ub = use_s + (size_t)b * words;
            const uint64_t *db = def_s + (size_t)b * words;
            const uint64_t *bp = phi_def + (size_t)b * words;
            bool any_prop = false;
            for (uint32_t w = 0u; w < words; w++) {
                uint64_t v = ub[w] | (lo[w] & ~db[w]);
                li[w] = v;
                if ((v & ~bp[w]) != 0u) { any_prop = true; }
            }
            if (any_prop) {
                uint32_t ps = pred_off[b];
                uint32_t pe = pred_off[b + 1u];
                for (uint32_t pi = ps; pi < pe; pi++) {
                    uint32_t pb = pred_data[pi];
                    uint64_t *plo = live_out + (size_t)pb * words;
                    bool lo_ch = false;
                    for (uint32_t w = 0u; w < words; w++) {
                        uint64_t add = li[w] & ~bp[w];
                        if ((plo[w] | add) != plo[w]) {
                            plo[w] |= add;
                            lo_ch = true;
                        }
                    }
                    if (lo_ch && !in_wl[pb]) {
                        in_wl[pb] = 1u;
                        wl[wl_tail++] = pb;
                        if (wl_tail == wl_cap) { wl_tail = 0u; }
                    }
                }
            }
        }
        while (wl_head != wl_tail) {
            uint32_t b = wl[wl_head++];
            if (wl_head == wl_cap) { wl_head = 0u; }
            in_wl[b] = 0u;

            const uint64_t *lo = live_out + (size_t)b * words;
            uint64_t *li = live_in + (size_t)b * words;
            const uint64_t *ub = use_s + (size_t)b * words;
            const uint64_t *db = def_s + (size_t)b * words;
            const uint64_t *bp = phi_def + (size_t)b * words;

            bool li_changed = false;
            for (uint32_t w = 0u; w < words; w++) {
                uint64_t next_in = ub[w] | (lo[w] & ~db[w]);
                if (next_in != li[w]) {
                    li[w] = next_in;
                    li_changed = true;
                }
            }
            if (li_changed) {
                uint32_t ps = pred_off[b];
                uint32_t pe = pred_off[b + 1u];
                for (uint32_t pi = ps; pi < pe; pi++) {
                    uint32_t pb = pred_data[pi];
                    uint64_t *plo = live_out + (size_t)pb * words;
                    bool lo_ch = false;
                    for (uint32_t w = 0u; w < words; w++) {
                        uint64_t add = li[w] & ~bp[w];
                        if ((plo[w] | add) != plo[w]) {
                            plo[w] |= add;
                            lo_ch = true;
                        }
                    }
                    if (lo_ch && !in_wl[pb]) {
                        in_wl[pb] = 1u;
                        wl[wl_tail++] = pb;
                        if (wl_tail == wl_cap) { wl_tail = 0u; }
                    }
                }
            }
        }
        }
    }
    /* 3-4. Compute loop-depth & cold-block weighting BEFORE interval walk, then fuse
     *      live-interval building + hot/cold tracking + use_cnt + weight accumulation! */
    uint8_t *bb_depth = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, nb);
    uint8_t *bb_cold = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, nb);
    uint8_t *bb_is_hdr = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, nb);
    uint8_t *bb_sw_arm = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, nb);
    if (nb > 1u) {
        uint32_t *hdr_max_tail = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, nb);
        memset(hdr_max_tail, 0xff, sizeof(uint32_t) * nb);
        for (uint32_t b = 0u; b < nb; b++) {
            uint32_t last = fn->blocks[b].last_inst;
            if (last == ZEUS_IR_NONE) { continue; }
            const ZeusIrInst *term = &fn->insts[last];
            if (term->op == IR_BR) {
                if (term->cmp == 1u && term->c < nb && term->c != 0u) { bb_cold[term->c] = 1u; }
                else if (term->cmp == 2u && term->b < nb && term->b != 0u) { bb_cold[term->b] = 1u; }
            } else if ((term->op == IR_UNREACHABLE || term->op == IR_TRAP) && b != 0u) {
                bb_cold[b] = 1u;
            } else if (term->op == IR_SWITCH && term->arg_count >= 6u) {
                if (term->b < nb) { bb_sw_arm[term->b] = 1u; }
                for (uint32_t si = 0u; si < term->arg_count; si++) {
                    uint32_t tb = fn->arg_pool[term->arg_start + si];
                    if (tb < nb) { bb_sw_arm[tb] = 1u; }
                }
            }
            uint32_t ns = 0u;
            if (term->op == IR_JMP) { ns = 1u; }
            else if (term->op == IR_BR) { ns = 2u; }
            else if (term->op == IR_SWITCH) { ns = 1u + term->arg_count; }
            else if (term->op == IR_INDIRECT_BR) { ns = term->arg_count; }
            for (uint32_t s = 0u; s < ns; s++) {
                uint32_t sb = (term->op == IR_JMP) ? term->a
                              : (term->op == IR_BR
                                     ? (s == 0u ? term->b : term->c)
                                     : (term->op == IR_INDIRECT_BR
                                            ? fn->arg_pool[term->arg_start + s]
                                            : (s == 0u ? term->b : fn->arg_pool[term->arg_start + s - 1u])));
                if (sb <= b && (hdr_max_tail[sb] == UINT32_MAX || b > hdr_max_tail[sb])) {
                    hdr_max_tail[sb] = b;
                }
            }
        }
        for (uint32_t hdr = 0u; hdr < nb; hdr++) {
            if (hdr_max_tail[hdr] == UINT32_MAX) { continue; }
            bb_cold[hdr] = 0u;
            bb_is_hdr[hdr] = 1u;
            bb_sw_arm[hdr] = 0u;
            for (uint32_t k = hdr; k <= hdr_max_tail[hdr]; k++) {
                if (bb_depth[k] < 4u) { bb_depth[k]++; }
            }
        }
        for (uint32_t b = 1u; b < nb; b++) {
            if (bb_cold[b]) { continue; }
            bool has_call = false;
            for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                 cur = fn->insts[cur].next_inst) {
                if ((fn->insts[cur].op == IR_CALL &&
                     zeus_match_inline_math_call(fn, &fn->insts[cur], target, inline_math_mask) == 0) ||
                    fn->insts[cur].op == IR_UNREACHABLE ||
                    fn->insts[cur].op == IR_TRAP) {
                    has_call = true;
                    break;
                }
            }
            if (has_call) {
                if (bb_depth[b] == 0u) {
                    bb_cold[b] = 1u;
                } else if (!bb_is_hdr[b]) {
                    /* Non-header call block inside a loop (cold slow path or switch arm call):
                     * discount its weight so loop-header invariants are not evicted by it. */
                    bb_sw_arm[b] = 1u;
                }
            }
        }
        /* Propagate bb_sw_arm through entire switch-arm subtrees (including small inner loops
         * like `for (c=0; c<4; c++)` inside 1-of-80 VM opcode cases!): any block whose
         * forward predecessors (p < b) are ALL marked bb_sw_arm inherits bb_sw_arm! */
        uint32_t *fwd_total = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, nb);
        uint32_t *fwd_sw = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, nb);
        for (uint32_t b = 0u; b < nb; b++) {
            if (b > 0u && !bb_sw_arm[b] && fwd_total[b] > 0u && fwd_sw[b] == fwd_total[b]) {
                bb_sw_arm[b] = 1u;
            }
            uint32_t last = fn->blocks[b].last_inst;
            if (last == ZEUS_IR_NONE) { continue; }
            const ZeusIrInst *term = &fn->insts[last];
            uint32_t ns = 0u;
            if (term->op == IR_JMP) { ns = 1u; }
            else if (term->op == IR_BR) { ns = 2u; }
            else if (term->op == IR_SWITCH) { ns = 1u + term->arg_count; }
            else if (term->op == IR_INDIRECT_BR) { ns = term->arg_count; }
            for (uint32_t s = 0u; s < ns; s++) {
                uint32_t sb = (term->op == IR_JMP) ? term->a
                              : (term->op == IR_BR
                                     ? (s == 0u ? term->b : term->c)
                                     : (term->op == IR_INDIRECT_BR
                                            ? fn->arg_pool[term->arg_start + s]
                                            : (s == 0u ? term->b : fn->arg_pool[term->arg_start + s - 1u])));
                if (sb > b && sb < nb) {
                    fwd_total[sb]++;
                    if (bb_sw_arm[b] || (term->op == IR_SWITCH && term->arg_count >= 6u)) {
                        fwd_sw[sb]++;
                    }
                }
            }
        }
        /* Never mark an outer loop header that contains a big switch as a switch arm */
        for (uint32_t b = 0u; b < nb; b++) {
            if (bb_is_hdr[b] && bb_depth[b] == 1u) { bb_sw_arm[b] = 0u; }
        }
    }

    Interval *ivs = ZEUS_ARENA_NEW_ARRAY(ar, Interval, ninst);
    uint8_t *has_hot_touch = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, ninst);
    for (uint32_t i = 0u; i < ninst; i++) {
        ivs[i].inst_id = i;
        if (fn->insts[i].op == IR_ARG || fn->insts[i].op == IR_SRET_PTR) {
            /* All IR_ARG & IR_SRET_PTR values are materialized simultaneously in the function prologue */
            ivs[i].start = 0u;
            ivs[i].end = 1u;
            has_hot_touch[i] = 1u;
        } else {
            ivs[i].start = inst_pos[i];
            ivs[i].end = inst_pos[i];
        }
        ivs[i].is_fp = out->is_fp[i] != 0u;
        ivs[i].is_vec = (arch == RA_ARM64 && zeus_ir_type_is_vec(fn->insts[i].type));
        ivs[i].hint_val = ZEUS_IR_NONE;
        ivs[i].reg = -1;
    }

    uint32_t *use_cnt = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, ninst);
    for (uint32_t b = 0u; b < nb; b++) {
        if (fn->blocks[b].first_inst == ZEUS_IR_NONE) { continue; }
        if (g_cnt > 0u) {
            const uint64_t *li = live_in + (size_t)b * words;
            const uint64_t *lo = live_out + (size_t)b * words;

            for (uint32_t w = 0u; w < words; w++) {
                uint64_t bits = lo[w] | li[w];
                while (bits != 0u) {
                    uint32_t bit = ctz64_c11(bits);
                    uint64_t mask = UINT64_C(1) << bit;
                    bits &= ~mask;
                    uint32_t gid = w * 64u + bit;
                    uint32_t i = g_to_val[gid];
                    if ((lo[w] & mask) != 0u) {
                        extend_range(&ivs[i], bb_start[b], bb_end[b]);
                    } else {
                        extend_range(&ivs[i], bb_start[b], bb_start[b]);
                    }
                }
            }
        }

        uint32_t bw = bb_cold[b] ? 1u : (bb_depth[b] > 0u ? (16u << ((uint32_t)bb_depth[b] * 2u)) : 4u);
        uint8_t b_ldepth = bb_cold[b] ? 0u : bb_depth[b];
        if (!bb_cold[b] && bb_depth[b] > 0u) {
            if (bb_is_hdr[b] && !bb_sw_arm[b]) {
                bw = bw << 1;
            } else if (bb_sw_arm[b]) {
                bw = (bw >> 3);
                if (bw < 4u) { bw = 4u; }
                b_ldepth = (bb_depth[b] > 1u) ? (uint8_t)(bb_depth[b] - 1u) : 0u;
            }
        }
        uint8_t hot_b = (uint8_t)(bb_cold[b] ? 0u : 1u);
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            if (alias[cur] != cur) { continue; }
            const ZeusIrInst *ins = &fn->insts[cur];
            uint32_t p = inst_pos[cur];
            ivs[cur].weight = sat_add_u32(ivs[cur].weight, bw);
            has_hot_touch[cur] |= hot_b;
            if (b_ldepth > ivs[cur].max_loop_depth) { ivs[cur].max_loop_depth = b_ldepth; }
            if (ins->op == IR_PHI) {
                /* All PHIs in block b are defined simultaneously at bb_start[b]
                 * and written at the end of every predecessor block pbb. */
                extend_range(&ivs[cur], bb_start[b], bb_start[b] + 1u);
                for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                    uint32_t pbb = fn->arg_pool[ins->arg_start + k];
                    uint32_t pv = fn->arg_pool[ins->arg_start + k + 1u];
                    uint32_t p_bw = (pbb < nb)
                                        ? (bb_cold[pbb] ? 1u
                                           : (bb_depth[pbb] > 0u ? (16u << ((uint32_t)bb_depth[pbb] * 2u)) : 4u))
                                        : bw;
                    uint8_t p_hot = (pbb < nb) ? (uint8_t)(bb_cold[pbb] ? 0u : 1u) : hot_b;
                    if (pbb < nb) {
                        extend_range(&ivs[cur], bb_end[pbb], bb_end[pbb]);
                    }
                    if (pv < ninst) {
                        uint32_t v = alias[pv];
                        if (pbb < nb && allocable[v]) {
                            extend_range(&ivs[v], bb_end[pbb], bb_end[pbb]);
                        }
                        if (v != cur) {
                            use_cnt[v]++;
                            ivs[cur].weight = sat_add_u32(ivs[cur].weight, p_bw);
                            ivs[v].weight = sat_add_u32(ivs[v].weight, p_bw);
                            has_hot_touch[cur] |= p_hot;
                            has_hot_touch[v] |= p_hot;
                            uint8_t p_ld = (pbb < nb && !bb_cold[pbb]) ? bb_depth[pbb] : 0u;
                            if (p_ld > ivs[cur].max_loop_depth) { ivs[cur].max_loop_depth = p_ld; }
                            if (p_ld > ivs[v].max_loop_depth) { ivs[v].max_loop_depth = p_ld; }
                        }
                    }
                }
                continue;
            }
            if (ins->op == IR_CALL) {
                if (ins->sym.ptr == NULL && ins->a < ninst) {
                    uint32_t v = alias[ins->a];
                    if (allocable[v]) { extend_end(&ivs[v], p); }
                    use_cnt[v]++;
                    ivs[v].weight = sat_add_u32(ivs[v].weight, bw);
                    has_hot_touch[v] |= hot_b;
                    if (b_ldepth > ivs[v].max_loop_depth) { ivs[v].max_loop_depth = b_ldepth; }
                }
                if (ins->call_ret_ptr < ninst) {
                    uint32_t v = alias[ins->call_ret_ptr];
                    uint32_t end_p = (ins->call->ret_abi.kind != ABI_STRUCT_INDIRECT) ? (p + 1u) : p;
                    if (allocable[v]) { extend_end(&ivs[v], end_p); }
                    use_cnt[v]++;
                    ivs[v].weight = sat_add_u32(ivs[v].weight, bw);
                    has_hot_touch[v] |= hot_b;
                    if (b_ldepth > ivs[v].max_loop_depth) { ivs[v].max_loop_depth = b_ldepth; }
                }
                for (uint32_t k = 0u; k < ins->arg_count; k++) {
                    uint32_t av = fn->arg_pool[ins->arg_start + k];
                    if (av < ninst) {
                        uint32_t v = alias[av];
                        if (allocable[v]) { extend_end(&ivs[v], p); }
                        use_cnt[v]++;
                        ivs[v].weight = sat_add_u32(ivs[v].weight, bw);
                        has_hot_touch[v] |= hot_b;
                        if (b_ldepth > ivs[v].max_loop_depth) { ivs[v].max_loop_depth = b_ldepth; }
                    }
                }
            } else if (ins->op == IR_BR || ins->op == IR_SWITCH ||
                       ins->op == IR_INDIRECT_BR || ins->op == IR_RET) {
                if (ins->a < ninst) {
                    uint32_t v = alias[ins->a];
                    if (allocable[v]) { extend_end(&ivs[v], p); }
                    use_cnt[v]++;
                    ivs[v].weight = sat_add_u32(ivs[v].weight, bw);
                    has_hot_touch[v] |= hot_b;
                    if (b_ldepth > ivs[v].max_loop_depth) { ivs[v].max_loop_depth = b_ldepth; }
                }
            } else if (ins->op != IR_JMP && ins->op != IR_ALLOCA && ins->op != IR_ARG &&
                       ins->op != IR_SRET_PTR &&
                       ins->op != IR_CONST_I && ins->op != IR_CONST_F &&
                       ins->op != IR_SYM_ADDR && ins->op != IR_GLOBAL_ADDR &&
                       ins->op != IR_BLOCK_ADDR) {
                if (ins->a < ninst) {
                    uint32_t v = alias[ins->a];
                    if (allocable[v]) { extend_end(&ivs[v], p); }
                    use_cnt[v]++;
                    ivs[v].weight = sat_add_u32(ivs[v].weight, bw);
                    has_hot_touch[v] |= hot_b;
                    if (b_ldepth > ivs[v].max_loop_depth) { ivs[v].max_loop_depth = b_ldepth; }
                }
                if (ins->b < ninst) {
                    uint32_t v = alias[ins->b];
                    if (allocable[v]) { extend_end(&ivs[v], p); }
                    use_cnt[v]++;
                    ivs[v].weight = sat_add_u32(ivs[v].weight, bw);
                    has_hot_touch[v] |= hot_b;
                    if (b_ldepth > ivs[v].max_loop_depth) { ivs[v].max_loop_depth = b_ldepth; }
                }
                if (ins->c < ninst) {
                    uint32_t v = alias[ins->c];
                    if (allocable[v]) { extend_end(&ivs[v], p); }
                    use_cnt[v]++;
                    ivs[v].weight = sat_add_u32(ivs[v].weight, bw);
                    has_hot_touch[v] |= hot_b;
                    if (b_ldepth > ivs[v].max_loop_depth) { ivs[v].max_loop_depth = b_ldepth; }
                }
            }
        }
    }
    for (uint32_t i = 0u; i < ninst; i++) {
        if (!has_hot_touch[i]) {
            ivs[i].is_cold_only = true;
        }
    }
    /* Constants & symbol/global addresses rematerialize without stack traffic, so discount
     * their spill priority and avoid wasting registers on 1-use local or non-loop remat values! */
    for (uint32_t i = 0u; i < ninst; i++) {
        ZeusIrOp iop = fn->insts[i].op;
        if (iop == IR_CONST_I || iop == IR_CONST_F ||
            iop == IR_SYM_ADDR || iop == IR_GLOBAL_ADDR || iop == IR_TLS_ADDR) {
            uint32_t raw_w = ivs[i].weight;
            ivs[i].is_remat = true;
            /* Symbol/global addresses cost 2 insns (ADRP+ADD) to rematerialize vs 1 for consts */
            if (iop == IR_SYM_ADDR || iop == IR_GLOBAL_ADDR) {
                ivs[i].weight = (raw_w + 2u) / 3u;
            } else {
                ivs[i].weight = (raw_w + 7u) / 8u;
            }
            if (ivs[i].weight == 0u) { ivs[i].weight = 1u; }
            /* Skip allocating 1-use same-block or purely non-loop (def+use depth 0) remat values,
             * while keeping LICM-hoisted depth-0 defs that are used inside loops (raw_w >= 10)! */
            if (use_cnt[i] <= 1u && ((is_global == NULL || !is_global[i]) || raw_w <= 2u)) {
                allocable[i] = 0u;
            } else if (arch == RA_ARM64 && ninst >= 128u &&
                       ivs[i].max_loop_depth == 0u && use_cnt[i] <= 2u &&
                       (iop == IR_CONST_I || iop == IR_SYM_ADDR || iop == IR_GLOBAL_ADDR)) {
                /* Under register pressure on ARM64, rematerialize low-use non-loop constants &
                 * global addresses on demand instead of stealing registers from live variables! */
                allocable[i] = 0u;
            }
        }
    }

    uint32_t *coalesced_to = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, ninst);
    uint8_t *is_coalesce_dst = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, ninst);
    memset(coalesced_to, 0xff, sizeof(uint32_t) * ninst);

    if (phi_cnt > 0u)
    for (uint32_t b = 0u; b < nb; b++) {
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *phi = &fn->insts[cur];
            if (phi->op != IR_PHI) { break; }
            if (!allocable[cur]) { continue; }
            uint32_t root = coalesce_root(coalesced_to, cur);
            bool track_siblings = (cur == root && !is_coalesce_dst[root]);
            uint32_t coal_v[16];
            uint32_t coal_def_bb[16];
            uint32_t coal_pbb[16];
            uint32_t coal_cnt = 0u;
            /* Pass 0: prioritize loop backedges (pbb >= b); Pass 1: forward edges (pbb < b) */
            for (int cpass = 0; cpass < 2; cpass++)
            for (uint32_t k = 0u; k < phi->arg_count; k += 2u) {
                uint32_t pbb = fn->arg_pool[phi->arg_start + k];
                if ((cpass == 0) ? (pbb < b) : (pbb >= b)) { continue; }
                uint32_t pv_raw = fn->arg_pool[phi->arg_start + k + 1u];
                uint32_t pval = pv_raw < ninst ? alias[pv_raw] : pv_raw;
                if (pbb >= nb || pval >= ninst || pval == cur || pval == root) { continue; }
                if (!allocable[pval]) { continue; }
                uint32_t pterm = fn->blocks[pbb].last_inst;
                if (pterm == ZEUS_IR_NONE) { continue; }
                bool is_br_pred = false;
                if (fn->insts[pterm].op == IR_JMP) {
                    if (fn->insts[pterm].a != b) { continue; }
                } else if (fn->insts[pterm].op == IR_BR) {
                    uint32_t bt = fn->insts[pterm].b;
                    uint32_t bf = fn->insts[pterm].c;
                    if (bt == bf || (bt != b && bf != b)) { continue; }
                    uint32_t other_b = (bt == b) ? bf : bt;
                    if (fn->insts[pval].block_id != pbb || g_cnt == 0u) { continue; }
                    uint32_t g_p = val_to_g[pval];
                    uint32_t g_r = val_to_g[root];
                    if (other_b < nb) {
                        if (g_p != ZEUS_IR_NONE &&
                            bitset_test(live_in + (size_t)other_b * words, g_p)) {
                            continue;
                        }
                        if (g_r != ZEUS_IR_NONE &&
                            bitset_test(live_in + (size_t)other_b * words, g_r)) {
                            continue;
                        }
                    }
                    is_br_pred = true;
                } else {
                    continue;
                }

                /* Case A: Direct predecessor pbb defines pval
                 * Case B: pbb is an empty critical-edge trampoline (sole inst IR_JMP b)
                 *         and its predecessor def_bb defines non-PHI pval, and root is dead
                 *         on all paths leaving def_bb (handles rotated loop backedges & diamonds!)
                 * Case C: Loop-header increment (`def_bb == b`, e.g. `while (nVmStep++)`):
                 *         root dies inside b at pval and is NOT live-out of b! */
                uint32_t def_bb = fn->insts[pval].block_id;
                bool is_tramp = false;
                if (def_bb != pbb) {
                    bool allow_tramp_dst = (!is_coalesce_dst[root]) ||
                                           (track_siblings && coal_cnt > 0u && coal_cnt < 16u);
                    if (def_bb == b && cur == root && !is_coalesce_dst[root] &&
                        fn->insts[pval].op != IR_PHI &&
                        out->is_fp[pval] == out->is_fp[root] &&
                        coalesced_to[pval] == ZEUS_IR_NONE && !is_coalesce_dst[pval]) {
                        uint32_t g_root = val_to_g[root];
                        if (g_root != ZEUS_IR_NONE &&
                            bitset_test(live_out + (size_t)b * words, g_root)) {
                            continue;
                        }
                        /* Ensure no other block uses root (if g_root == NONE, root is local to b) */
                    } else if (fn->blocks[pbb].first_inst != pterm ||
                        (fn->insts[pval].op == IR_PHI && def_bb == b) ||
                        cur != root || !allow_tramp_dst ||
                        def_bb >= nb || out->is_fp[pval] != out->is_fp[root] ||
                        coalesced_to[pval] != ZEUS_IR_NONE || is_coalesce_dst[pval]) {
                        continue;
                    } else {
                        uint32_t dterm = fn->blocks[def_bb].last_inst;
                        if (dterm == ZEUS_IR_NONE || fn->insts[dterm].op != IR_BR) {
                            continue;
                        }
                        bool direct_tramp = (fn->insts[dterm].b == pbb || fn->insts[dterm].c == pbb);
                        bool reaches_pbb = direct_tramp;
                        if (!reaches_pbb && !is_coalesce_dst[root]) {
                            /* Allow 2-hop loop-latch chain: def_bb -> mid_bb -> pbb (e.g. zlib longest_match) */
                            uint32_t mids[2] = {fn->insts[dterm].b, fn->insts[dterm].c};
                            for (int mi = 0; mi < 2 && !reaches_pbb; mi++) {
                                uint32_t mb = mids[mi];
                                if (mb >= nb || mb == b || mb == def_bb) { continue; }
                                uint32_t mterm = fn->blocks[mb].last_inst;
                                if (mterm != ZEUS_IR_NONE && fn->insts[mterm].op == IR_BR &&
                                    (fn->insts[mterm].b == pbb || fn->insts[mterm].c == pbb)) {
                                    uint32_t g_r = val_to_g[root];
                                    if (g_r != ZEUS_IR_NONE &&
                                        !bitset_test(live_in + (size_t)mb * words, g_r) &&
                                        !bitset_test(live_out + (size_t)mb * words, g_r)) {
                                        reaches_pbb = true;
                                    }
                                }
                            }
                        }
                        if (!reaches_pbb) { continue; }
                        /* Verify root is dead on all paths leaving def_bb and pval doesn't escape into b */
                        uint32_t g_root = val_to_g[root];
                        uint32_t g_pval = val_to_g[pval];
                        if (g_root == ZEUS_IR_NONE || g_pval == ZEUS_IR_NONE) { continue; }
                        if (bitset_test(live_out + (size_t)def_bb * words, g_root)) { continue; }
                        if (bitset_test(live_in + (size_t)b * words, g_pval) &&
                            !bitset_test(phi_def + (size_t)b * words, g_pval)) {
                            continue;
                        }
                        if (is_coalesce_dst[root]) {
                            /* Multi-sibling trampoline coalescing: ensure pval is strictly dead
                             * on the OTHER branch of def_bb (so its entire live range is {def_bb, pbb})! */
                            if (!direct_tramp) { continue; }
                            uint32_t other_sb = (fn->insts[dterm].b == pbb) ? fn->insts[dterm].c
                                                                            : fn->insts[dterm].b;
                            if (other_sb < nb &&
                                bitset_test(live_in + (size_t)other_sb * words, g_pval)) {
                                continue;
                            }
                        }
                        is_tramp = true;
                    }
                } else {
                    if (out->is_fp[pval] != out->is_fp[root]) {
                        continue;
                    }
                    /* Only allow non-PHI pval when chaining through cur -> root */
                    if ((fn->insts[pval].op == IR_PHI && (pbb == b || cur != root)) ||
                        coalesced_to[pval] != ZEUS_IR_NONE || is_coalesce_dst[pval]) {
                        continue;
                    }
                    if (use_cnt[pval] > 1u || is_br_pred) {
                        /* Multi-use pval in pbb (e.g. loop-carried value also read in body):
                         * safe to coalesce if neither pval nor root escapes into b as non-PHI
                         * (and root is not read after pval in pbb, checked below). */
                        uint32_t g_pval = val_to_g[pval];
                        uint32_t g_root = val_to_g[root];
                        if (g_pval != ZEUS_IR_NONE &&
                            bitset_test(live_in + (size_t)b * words, g_pval)) {
                            continue;
                        }
                        if (g_root != ZEUS_IR_NONE &&
                            bitset_test(live_in + (size_t)b * words, g_root) &&
                            !bitset_test(phi_def + (size_t)b * words, g_root)) {
                            continue;
                        }
                    }
                }

                /* When coalescing multiple incoming edges into the same PHI root, verify strict
                 * non-interference against every already-coalesced sibling member! */
                if (coal_cnt > 0u) {
                    bool sib_conflict = false;
                    uint32_t g_p = val_to_g[pval];
                    for (uint32_t ci = 0u; ci < coal_cnt; ci++) {
                        uint32_t m_def = coal_def_bb[ci];
                        uint32_t m_pbb = coal_pbb[ci];
                        uint32_t g_m = val_to_g[coal_v[ci]];
                        if (m_def == def_bb || m_pbb == def_bb ||
                            m_def == pbb || m_pbb == pbb) {
                            sib_conflict = true;
                            break;
                        }
                        if (g_m != ZEUS_IR_NONE &&
                            (bitset_test(live_in + (size_t)def_bb * words, g_m) ||
                             bitset_test(live_out + (size_t)def_bb * words, g_m) ||
                             bitset_test(live_in + (size_t)pbb * words, g_m) ||
                             bitset_test(live_out + (size_t)pbb * words, g_m))) {
                            sib_conflict = true;
                            break;
                        }
                        if (g_p != ZEUS_IR_NONE &&
                            (bitset_test(live_in + (size_t)m_def * words, g_p) ||
                             bitset_test(live_out + (size_t)m_def * words, g_p) ||
                             bitset_test(live_in + (size_t)m_pbb * words, g_p) ||
                             bitset_test(live_out + (size_t)m_pbb * words, g_p))) {
                            sib_conflict = true;
                            break;
                        }
                    }
                    if (sib_conflict) { continue; }
                }

                /* Verify neither cur nor root (nor anything coalesced into root) is read
                 * by any non-PHI instruction in def_bb after pval */
                bool p_used_after = false;
                uint32_t scan_start = (fn->insts[pval].op == IR_PHI)
                                          ? fn->blocks[def_bb].first_inst
                                          : fn->insts[pval].next_inst;
                for (uint32_t it = scan_start; it != ZEUS_IR_NONE;
                     it = fn->insts[it].next_inst) {
                    if (alias[it] != it) { continue; }
                    const ZeusIrInst *ti = &fn->insts[it];
                    if (ti->op == IR_PHI) { continue; }
                    if (ti->op == IR_CALL) {
                        uint32_t fa = ti->a < ninst ? alias[ti->a] : ti->a;
                        if (ti->sym.ptr == NULL && fa < ninst &&
                            coalesce_root(coalesced_to, fa) == root) {
                            p_used_after = true;
                            break;
                        }
                        if (ti->call_ret_ptr != ZEUS_IR_NONE) {
                            uint32_t rp = ti->call_ret_ptr < ninst ? alias[ti->call_ret_ptr] : ti->call_ret_ptr;
                            if (rp < ninst && coalesce_root(coalesced_to, rp) == root) {
                                p_used_after = true;
                                break;
                            }
                        }
                        for (uint32_t ai = 0u; ai < ti->arg_count; ai++) {
                            uint32_t av_raw = fn->arg_pool[ti->arg_start + ai];
                            uint32_t av = av_raw < ninst ? alias[av_raw] : av_raw;
                            if (av < ninst && coalesce_root(coalesced_to, av) == root) {
                                p_used_after = true;
                                break;
                            }
                        }
                        if (p_used_after) { break; }
                    } else if (ti->op != IR_JMP && ti->op != IR_ALLOCA && ti->op != IR_ARG &&
                               ti->op != IR_CONST_I && ti->op != IR_CONST_F &&
                               ti->op != IR_SYM_ADDR && ti->op != IR_GLOBAL_ADDR && ti->op != IR_TLS_ADDR) {
                        uint32_t ta = ti->a < ninst ? alias[ti->a] : ti->a;
                        uint32_t tb = ti->b < ninst ? alias[ti->b] : ti->b;
                        uint32_t tc = ti->c < ninst ? alias[ti->c] : ti->c;
                        if ((ta < ninst && coalesce_root(coalesced_to, ta) == root) ||
                            (tb < ninst && coalesce_root(coalesced_to, tb) == root) ||
                            (tc < ninst && coalesce_root(coalesced_to, tc) == root)) {
                            p_used_after = true;
                            break;
                        }
                    }
                }
                if (p_used_after) { continue; }
                (void)is_tramp;
                /* Verify neither root nor pval is an incoming value to any OTHER PHI in block b from pbb */
                bool other_phi_reads_p = false;
                for (uint32_t op = fn->blocks[b].first_inst; op != ZEUS_IR_NONE;
                     op = fn->insts[op].next_inst) {
                    const ZeusIrInst *ophi = &fn->insts[op];
                    if (ophi->op != IR_PHI) { break; }
                    if (op == cur) { continue; }
                    for (uint32_t ok = 0u; ok < ophi->arg_count; ok += 2u) {
                        if (fn->arg_pool[ophi->arg_start + ok] == pbb) {
                            uint32_t ov_raw = fn->arg_pool[ophi->arg_start + ok + 1u];
                            uint32_t ov = ov_raw < ninst ? alias[ov_raw] : ov_raw;
                            if (ov < ninst &&
                                (ov == pval || coalesce_root(coalesced_to, ov) == root)) {
                                other_phi_reads_p = true;
                                break;
                            }
                        }
                    }
                    if (other_phi_reads_p) { break; }
                }
                if (other_phi_reads_p) { continue; }

                /* Safe to coalesce pval into root! Extend root's interval & weight */
                coalesced_to[pval] = root;
                is_coalesce_dst[root] = 1u;
                if (track_siblings && coal_cnt < 16u) {
                    coal_v[coal_cnt] = pval;
                    coal_def_bb[coal_cnt] = def_bb;
                    coal_pbb[coal_cnt] = pbb;
                    coal_cnt++;
                } else {
                    track_siblings = false;
                }
                extend_range(&ivs[root], ivs[pval].start, ivs[pval].end);
                ivs[root].weight = sat_add_u32(ivs[root].weight, ivs[pval].weight);
            }
        }
    }

    /* 4a-exit: Uniform-Root Exit-PHI Coalescing.
     * When every incoming edge of an exit PHI `cur` in block `b` already shares the EXACT
     * same coalesce root `R` (e.g. a multi-exit loop where `m_phi` and `m_next` are both
     * coalesced to `R`) and `R` is dead upon entering `b` with zero live-range interference,
     * coalesce `cur` into `R` so ALL exit-edge trampoline moves vanish completely! */
    if (phi_cnt > 0u && g_cnt > 0u && nb <= 4096u) {
        uint32_t *class_head = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, ninst);
        uint32_t *class_tail = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, ninst);
        uint32_t *class_next = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, ninst);
        uint32_t *class_size = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, ninst);
        memset(class_head, 0xff, sizeof(uint32_t) * ninst);
        memset(class_tail, 0xff, sizeof(uint32_t) * ninst);
        memset(class_next, 0xff, sizeof(uint32_t) * ninst);
        for (uint32_t m = 0u; m < ninst; m++) {
            if (!allocable[m]) { continue; }
            uint32_t mr = coalesce_root(coalesced_to, m);
            if (class_head[mr] == ZEUS_IR_NONE) {
                class_head[mr] = m;
                class_tail[mr] = m;
            } else {
                class_next[class_tail[mr]] = m;
                class_tail[mr] = m;
            }
            class_size[mr]++;
        }

        ValBlockLiveCache vlc;
        vlc.live_in = live_in;
        vlc.live_out = live_out;
        vlc.nb = nb;
        vlc.words = words;
        vlc.bwords = (nb + 63u) / 64u;
        vlc.g_cnt = g_cnt;
        vlc.val_in = ZEUS_ARENA_NEW_ARRAY(ar, uint64_t *, g_cnt);
        vlc.val_out = ZEUS_ARENA_NEW_ARRAY(ar, uint64_t *, g_cnt);
        vlc.ar = ar;

        uint32_t coal_budget = 65536u;

        for (uint32_t b = 0u; b < nb && coal_budget > 0u; b++) {
            for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE && coal_budget > 0u;
                 cur = fn->insts[cur].next_inst) {
                const ZeusIrInst *phi = &fn->insts[cur];
                if (phi->op != IR_PHI) { break; }
                if (!allocable[cur] || coalesced_to[cur] != ZEUS_IR_NONE || is_coalesce_dst[cur] ||
                    phi->arg_count < 2u) {
                    continue;
                }
                uint32_t uniform_r = ZEUS_IR_NONE;
                bool all_same_r = true;
                for (uint32_t k = 0u; k < phi->arg_count; k += 2u) {
                    uint32_t pv = fn->arg_pool[phi->arg_start + k + 1u];
                    if (pv >= ninst) { all_same_r = false; break; }
                    uint32_t pval = alias[pv];
                    if (!allocable[pval]) { all_same_r = false; break; }
                    uint32_t pr = coalesce_root(coalesced_to, pval);
                    if (pr == cur || !allocable[pr] || out->is_fp[pr] != out->is_fp[cur]) {
                        all_same_r = false;
                        break;
                    }
                    if (uniform_r == ZEUS_IR_NONE) { uniform_r = pr; }
                    else if (uniform_r != pr) { all_same_r = false; break; }
                }
                if (!all_same_r || uniform_r == ZEUS_IR_NONE || class_size[uniform_r] > 64u) {
                    continue;
                }
                /* Ensure no other PHI in b already targets uniform_r */
                bool conflict = false;
                for (uint32_t op = fn->blocks[b].first_inst; op != ZEUS_IR_NONE;
                     op = fn->insts[op].next_inst) {
                    if (fn->insts[op].op != IR_PHI) { break; }
                    if (op != cur && coalesce_root(coalesced_to, op) == uniform_r) {
                        conflict = true;
                        break;
                    }
                }
                if (conflict) { continue; }
                /* Exact non-interference check against every member of uniform_r's class */
                uint32_t g_cur = val_to_g[cur];
                for (uint32_t m = class_head[uniform_r]; m != ZEUS_IR_NONE && !conflict;
                     m = class_next[m]) {
                    if (coal_budget == 0u) { conflict = true; break; }
                    coal_budget--;
                    uint32_t m_bb = fn->insts[m].block_id;
                    if (m_bb == b) { conflict = true; break; }
                    uint32_t g_m = val_to_g[m];
                    if (g_m != ZEUS_IR_NONE &&
                        (bitset_test(live_in + (size_t)b * words, g_m) ||
                         bitset_test(live_out + (size_t)b * words, g_m))) {
                        conflict = true;
                        break;
                    }
                    if (g_cur != ZEUS_IR_NONE) {
                        if (m_bb < nb &&
                            (bitset_test(live_in + (size_t)m_bb * words, g_cur) ||
                             bitset_test(live_out + (size_t)m_bb * words, g_cur))) {
                            conflict = true;
                            break;
                        }
                        if (g_m != ZEUS_IR_NONE && val_live_blocks_conflict(&vlc, g_cur, g_m)) {
                            conflict = true;
                            break;
                        }
                    }
                }
                if (!conflict) {
                    coalesced_to[cur] = uniform_r;
                    is_coalesce_dst[uniform_r] = 1u;
                    coalesce_class_splice(class_head, class_tail, class_next, class_size,
                                          cur, uniform_r);
                    extend_range(&ivs[uniform_r], ivs[cur].start, ivs[cur].end);
                    ivs[uniform_r].weight = sat_add_u32(ivs[uniform_r].weight, ivs[cur].weight);
                }
            }
        }

        /* 4a-chain: Disjoint PHI-tree coalescing (e.g. guarded VM dispatch header -> switch PHI).
         * When PHI `cur` (root `r_dst`) receives an incoming value whose coalesce root `r_src` has
         * strictly disjoint per-block liveness across all coalesce members, merging `r_src` into
         * `r_dst` eliminates round-trip caller<->callee PHI copies! */
        for (uint32_t b = 0u; b < nb && coal_budget > 0u; b++) {
            for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE && coal_budget > 0u;
                 cur = fn->insts[cur].next_inst) {
                const ZeusIrInst *phi = &fn->insts[cur];
                if (phi->op != IR_PHI) { break; }
                if (!allocable[cur]) { continue; }
                uint32_t r_dst = coalesce_root(coalesced_to, cur);
                if (r_dst != cur) { continue; }
                for (uint32_t k = 0u; k < phi->arg_count && coal_budget > 0u; k += 2u) {
                    uint32_t pbb = fn->arg_pool[phi->arg_start + k];
                    uint32_t pv = fn->arg_pool[phi->arg_start + k + 1u];
                    if (pbb >= nb || pv >= ninst) { continue; }
                    uint32_t pval = alias[pv];
                    if (!allocable[pval]) { continue; }
                    uint32_t r_src = coalesce_root(coalesced_to, pval);
                    if (r_src == r_dst || !allocable[r_src] ||
                        fn->insts[r_src].op != IR_PHI ||
                        out->is_fp[r_src] != out->is_fp[r_dst]) {
                        continue;
                    }
                    if (class_size[r_src] == 0u || class_size[r_dst] == 0u ||
                        class_size[r_src] > 64u || class_size[r_dst] > 64u) {
                        continue;
                    }

                    bool chain_conflict = false;
                    for (uint32_t s_id = class_head[r_src];
                         s_id != ZEUS_IR_NONE && !chain_conflict;
                         s_id = class_next[s_id]) {
                        uint32_t s_bb = fn->insts[s_id].block_id;
                        uint32_t g_s = val_to_g[s_id];
                        for (uint32_t d_id = class_head[r_dst];
                             d_id != ZEUS_IR_NONE && !chain_conflict;
                             d_id = class_next[d_id]) {
                            if (coal_budget == 0u) { chain_conflict = true; break; }
                            coal_budget--;
                            uint32_t d_bb = fn->insts[d_id].block_id;
                            uint32_t g_d = val_to_g[d_id];
                            if (s_bb == d_bb) { chain_conflict = true; break; }
                            if (g_s != ZEUS_IR_NONE && d_bb < nb &&
                                (bitset_test(live_in + (size_t)d_bb * words, g_s) ||
                                 bitset_test(live_out + (size_t)d_bb * words, g_s))) {
                                chain_conflict = true;
                                break;
                            }
                            if (g_d != ZEUS_IR_NONE && s_bb < nb &&
                                (bitset_test(live_in + (size_t)s_bb * words, g_d) ||
                                 bitset_test(live_out + (size_t)s_bb * words, g_d))) {
                                chain_conflict = true;
                                break;
                            }
                            if (g_s != ZEUS_IR_NONE && g_d != ZEUS_IR_NONE &&
                                val_live_blocks_conflict(&vlc, g_s, g_d)) {
                                chain_conflict = true;
                                break;
                            }
                        }
                    }
                    if (chain_conflict) { continue; }

                    /* Ensure no other PHI in b or r_src's block conflicts with merging r_src -> r_dst */
                    uint32_t src_bb = fn->insts[r_src].block_id;
                    uint32_t chk_bbs[2] = {b, src_bb};
                    for (int cbi = 0; cbi < 2 && !chain_conflict; cbi++) {
                        uint32_t cb = chk_bbs[cbi];
                        if (cb >= nb) { continue; }
                        for (uint32_t op = fn->blocks[cb].first_inst; op != ZEUS_IR_NONE;
                             op = fn->insts[op].next_inst) {
                            const ZeusIrInst *ophi = &fn->insts[op];
                            if (ophi->op != IR_PHI) { break; }
                            if (op == cur || op == r_src) { continue; }
                            uint32_t op_r = coalesce_root(coalesced_to, op);
                            if (op_r == r_src || op_r == r_dst) {
                                chain_conflict = true;
                                break;
                            }
                            if (cb == b) {
                                for (uint32_t ok = 0u; ok < ophi->arg_count; ok += 2u) {
                                    if (fn->arg_pool[ophi->arg_start + ok] == pbb) {
                                        uint32_t ov = fn->arg_pool[ophi->arg_start + ok + 1u];
                                        if (ov < ninst) {
                                            uint32_t oroot = coalesce_root(coalesced_to, alias[ov]);
                                            if (oroot == r_src || oroot == r_dst) {
                                                chain_conflict = true;
                                                break;
                                            }
                                        }
                                    }
                                }
                                if (chain_conflict) { break; }
                            }
                        }
                    }
                    if (chain_conflict) { continue; }
                    coalesced_to[r_src] = r_dst;
                    is_coalesce_dst[r_dst] = 1u;
                    coalesce_class_splice(class_head, class_tail, class_next, class_size,
                                          r_src, r_dst);
                    extend_range(&ivs[r_dst], ivs[r_src].start, ivs[r_src].end);
                    ivs[r_dst].weight = sat_add_u32(ivs[r_dst].weight, ivs[r_src].weight);
                }
            }
        }
    }

    /* 4b. Coalesce dying 64-bit identity casts/copies, redundant ARM64 zero-extends,
     *     and ARM64 NEON MLA/FMLA accumulator operands (eliminating 2-address mov.16b copies) */
    if (has_copy_or_cast)
    for (uint32_t b = 0u; b < nb; b++) {
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            bool is_zext_noop = (arch == RA_ARM64 && ins->op == IR_ZEXT && arm64_val_is_zext(fn, ins->a));
            uint32_t src = ins->a;
            if (arch == RA_ARM64 && ins->op == IR_VADD &&
                (ins->type == IR_V4I32 || ins->type == IR_V4F32 || ins->type == IR_V2F64)) {
                uint32_t prev_id = ins->prev_inst;
                if (prev_id == ZEUS_IR_NONE || fn->insts[prev_id].op != IR_VMUL) {
                    continue;
                }
                if (ins->a == prev_id && ins->b != prev_id) {
                    src = ins->b;
                } else if (ins->b == prev_id && ins->a != prev_id) {
                    src = ins->a;
                } else {
                    continue;
                }
                if (!allocable[cur] || coalesced_to[cur] != ZEUS_IR_NONE || is_coalesce_dst[cur] ||
                    src >= ninst || !allocable[src] || !ivs[src].is_vec) {
                    continue;
                }
                uint32_t r_src = coalesce_root(coalesced_to, src);
                uint32_t ma = fn->insts[prev_id].a;
                uint32_t mb = fn->insts[prev_id].b;
                uint32_t r_ma = (ma < ninst) ? coalesce_root(coalesced_to, alias[ma]) : ZEUS_IR_NONE;
                uint32_t r_mb = (mb < ninst) ? coalesce_root(coalesced_to, alias[mb]) : ZEUS_IR_NONE;
                if (r_src == cur || r_src == r_ma || r_src == r_mb ||
                    ivs[r_src].end > inst_pos[cur]) {
                    continue;
                }
                coalesced_to[cur] = r_src;
                is_coalesce_dst[r_src] = 1u;
                extend_range(&ivs[r_src], ivs[cur].start, ivs[cur].end);
                ivs[r_src].weight = sat_add_u32(ivs[r_src].weight, ivs[cur].weight);
                continue;
            }
            if (arch == RA_ARM64 && ins->op == IR_VNEON &&
                (ins->cmp == IR_VNEON_SMLAL || ins->cmp == IR_VNEON_UMLAL ||
                 ins->cmp == IR_VNEON_SDOT || ins->cmp == IR_VNEON_UDOT ||
                 ins->cmp == IR_VNEON_SDOT64 || ins->cmp == IR_VNEON_UDOT64 ||
                 ins->cmp == IR_VNEON_F16_FMA)) {
                src = ins->a;
                bool is_q_acc = zeus_ir_type_is_vec128((ZeusIrType)ins->type);
                if (!allocable[cur] || coalesced_to[cur] != ZEUS_IR_NONE || is_coalesce_dst[cur] ||
                    src >= ninst || !allocable[src] ||
                    (is_q_acc ? !ivs[src].is_vec : !ivs[src].is_fp)) {
                    continue;
                }
                uint32_t r_src = coalesce_root(coalesced_to, src);
                uint32_t r_b = (ins->b < ninst) ? coalesce_root(coalesced_to, alias[ins->b]) : ZEUS_IR_NONE;
                uint32_t r_c = (ins->c < ninst) ? coalesce_root(coalesced_to, alias[ins->c]) : ZEUS_IR_NONE;
                if (r_src == cur || r_src == r_b || r_src == r_c ||
                    ivs[r_src].end > inst_pos[cur]) {
                    continue;
                }
                coalesced_to[cur] = r_src;
                is_coalesce_dst[r_src] = 1u;
                extend_range(&ivs[r_src], ivs[cur].start, ivs[cur].end);
                ivs[r_src].weight = sat_add_u32(ivs[r_src].weight, ivs[cur].weight);
                continue;
            }
            if (ins->op != IR_COPY && ins->op != IR_PTRTOINT && ins->op != IR_INTTOPTR &&
                !is_zext_noop) {
                continue;
            }
            /* Respect pre-regalloc live-range split barriers (opt_split.c sets cmp=1u) */
            if (ins->op == IR_COPY && ins->cmp != 0u) {
                continue;
            }
            if (!allocable[cur] || coalesced_to[cur] != ZEUS_IR_NONE ||
                is_coalesce_dst[cur]) {
                continue;
            }
            if (src >= ninst || !allocable[src] || out->is_fp[cur] != out->is_fp[src]) {
                continue;
            }
            if (is_zext_noop && coalesced_to[src] != ZEUS_IR_NONE) {
                continue;
            }
            uint32_t r_src = coalesce_root(coalesced_to, src);
            if (r_src == cur || ivs[r_src].end > inst_pos[cur]) {
                continue;
            }
            coalesced_to[cur] = r_src;
            is_coalesce_dst[r_src] = 1u;
            extend_range(&ivs[r_src], ivs[cur].start, ivs[cur].end);
            ivs[r_src].weight = sat_add_u32(ivs[r_src].weight, ivs[cur].weight);
        }
    }

    /* 4b2. Add post-coalescing PHI incoming weights (skip coalesced no-op edges and
     *      count each distinct incoming root at most once per PHI, since entering block b
     *      executes at most one predecessor edge!) */
    if (phi_cnt > 0u) {
        uint32_t *seen_phi_mark = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, ninst);
        uint32_t mark_id = 0u;
        for (uint32_t b = 0u; b < nb; b++) {
            uint32_t bw = 1u << ((uint32_t)bb_depth[b] * 2u);
            for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                 cur = fn->insts[cur].next_inst) {
                const ZeusIrInst *phi = &fn->insts[cur];
                if (phi->op != IR_PHI) { break; }
                uint32_t dst_root = coalesce_root(coalesced_to, cur);
                uint32_t n_in = phi->arg_count / 2u;
                uint32_t epw = (n_in > 0u && bw > n_in) ? (bw / n_in) : 1u;
                mark_id++;
                for (uint32_t k = 0u; k < phi->arg_count; k += 2u) {
                    uint32_t pv = fn->arg_pool[phi->arg_start + k + 1u];
                    if (pv >= ninst) { continue; }
                    uint32_t v = alias[pv];
                    uint32_t src_root = coalesce_root(coalesced_to, v);
                    if (src_root == dst_root) { continue; } /* Coalesced self-copy: 0 moves! */
                    if (seen_phi_mark[src_root] == mark_id) { continue; } /* Already counted for this PHI */
                    seen_phi_mark[src_root] = mark_id;
                    ivs[src_root].weight = sat_add_u32(ivs[src_root].weight, epw);
                }
            }
        }
    }

    /* 4c. Detect intra-block lifetime holes for loop PHIs that die early in block b
     *     and are only redefined near the end of block b (e.g. ChaCha20/Blake2b state words). */
    if (g_cnt > 0u) {
        if (phi_cnt > 0u) {
        uint32_t *first_redef = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, ninst);
        uint32_t *last_pre_use = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, ninst);
        for (uint32_t b = 0u; b < nb; b++) {
            uint32_t phi_cnt_b = 0u;
            for (uint32_t c = fn->blocks[b].first_inst; c != ZEUS_IR_NONE;
                 c = fn->insts[c].next_inst) {
                if (fn->insts[c].op != IR_PHI) { break; }
                if (allocable[c] && coalesced_to[c] == ZEUS_IR_NONE &&
                    val_to_g[c] != ZEUS_IR_NONE &&
                    !bitset_test(live_out + (size_t)b * words, val_to_g[c])) {
                    first_redef[c] = bb_end[b];
                    last_pre_use[c] = bb_start[b] + 1u;
                    phi_cnt_b++;
                }
            }
            if (phi_cnt_b == 0u) { continue; }
            for (uint32_t c = fn->blocks[b].first_inst; c != ZEUS_IR_NONE;
                 c = fn->insts[c].next_inst) {
                if (alias[c] != c) { continue; }
                const ZeusIrInst *ins = &fn->insts[c];
                if (ins->op == IR_PHI) { continue; }
                uint32_t pos = inst_pos[c];
                if (coalesced_to[c] != ZEUS_IR_NONE) {
                    uint32_t r = coalesce_root(coalesced_to, c);
                    if (fn->insts[r].block_id == b && fn->insts[r].op == IR_PHI &&
                        pos < first_redef[r]) {
                        first_redef[r] = pos;
                    }
                }
                if (ins->op == IR_CALL) {
                    if (ins->sym.ptr == NULL && ins->a < ninst) {
                        uint32_t r = coalesce_root(coalesced_to, alias[ins->a]);
                        if (fn->insts[r].block_id == b && fn->insts[r].op == IR_PHI &&
                            pos <= first_redef[r] && pos > last_pre_use[r]) {
                            last_pre_use[r] = pos;
                        }
                    }
                    if (ins->call_ret_ptr < ninst) {
                        uint32_t r = coalesce_root(coalesced_to, alias[ins->call_ret_ptr]);
                        if (fn->insts[r].block_id == b && fn->insts[r].op == IR_PHI &&
                            pos <= first_redef[r] && pos > last_pre_use[r]) {
                            last_pre_use[r] = pos;
                        }
                    }
                    for (uint32_t k = 0u; k < ins->arg_count; k++) {
                        uint32_t av = fn->arg_pool[ins->arg_start + k];
                        if (av < ninst) {
                            uint32_t r = coalesce_root(coalesced_to, alias[av]);
                            if (fn->insts[r].block_id == b && fn->insts[r].op == IR_PHI &&
                                pos <= first_redef[r] && pos > last_pre_use[r]) {
                                last_pre_use[r] = pos;
                            }
                        }
                    }
                } else if (ins->op == IR_BR || ins->op == IR_SWITCH ||
                           ins->op == IR_INDIRECT_BR || ins->op == IR_RET) {
                    if (ins->a < ninst) {
                        uint32_t r = coalesce_root(coalesced_to, alias[ins->a]);
                        if (fn->insts[r].block_id == b && fn->insts[r].op == IR_PHI &&
                            pos <= first_redef[r] && pos > last_pre_use[r]) {
                            last_pre_use[r] = pos;
                        }
                    }
                } else if (ins->op != IR_JMP && ins->op != IR_ALLOCA && ins->op != IR_ARG &&
                           ins->op != IR_SRET_PTR &&
                           ins->op != IR_CONST_I && ins->op != IR_CONST_F &&
                           ins->op != IR_SYM_ADDR && ins->op != IR_GLOBAL_ADDR && ins->op != IR_TLS_ADDR) {
                    uint32_t ops[3] = {ins->a, ins->b, ins->c};
                    for (uint32_t oi = 0u; oi < 3u; oi++) {
                        if (ops[oi] < ninst) {
                            uint32_t r = coalesce_root(coalesced_to, alias[ops[oi]]);
                            if (fn->insts[r].block_id == b && fn->insts[r].op == IR_PHI &&
                                pos <= first_redef[r] && pos > last_pre_use[r]) {
                                last_pre_use[r] = pos;
                            }
                        }
                    }
                }
            }
            for (uint32_t c = fn->blocks[b].first_inst; c != ZEUS_IR_NONE;
                 c = fn->insts[c].next_inst) {
                if (fn->insts[c].op != IR_PHI) { break; }
                if (allocable[c] && coalesced_to[c] == ZEUS_IR_NONE &&
                    val_to_g[c] != ZEUS_IR_NONE &&
                    !bitset_test(live_out + (size_t)b * words, val_to_g[c]) &&
                    last_pre_use[c] < first_redef[c]) {
                    ivs[c].hole_start = last_pre_use[c];
                    ivs[c].hole_end = first_redef[c];
                }
            }
        }
        }

        /* 4d. Inter-block live-range splitting (dead-hole detection for high-pressure CFGs like
         *     sqlite3VdbeExec / luaV_execute): only needed when g_cnt > spill_thresh! */
        uint32_t split_thresh = is_x64 ? 6u : (is_rv64 ? 16u : 14u);
        if (nb >= 12u && g_cnt > split_thresh) {
            uint8_t *has_child = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, ninst);
            for (uint32_t i = 0u; i < ninst; i++) {
                if (coalesced_to[i] != ZEUS_IR_NONE) {
                    has_child[coalesce_root(coalesced_to, i)] = 1u;
                }
            }
            uint32_t min_w = (nb > 1000u) ? 8u : ((nb > 256u) ? 2u : 0u);
            uint32_t max_probes = (nb > 1000u) ? 64u : nb;
            for (uint32_t i = 0u; i < ninst; i++) {
                if (!allocable[i] || coalesced_to[i] != ZEUS_IR_NONE || has_child[i] != 0u) {
                    continue;
                }
                if (ivs[i].hole_start < ivs[i].hole_end || val_to_g[i] == ZEUS_IR_NONE) { continue; }
                if (ivs[i].end <= ivs[i].start + 24u || ivs[i].weight < min_w) { continue; }
                uint32_t gidx = val_to_g[i];
                /* Binary search first block with bb_end[b] > ivs[i].start */
                uint32_t lo_b = 0u, hi_b = nb;
                while (lo_b < hi_b) {
                    uint32_t mid = lo_b + (hi_b - lo_b) / 2u;
                    if (bb_end[mid] <= ivs[i].start) { lo_b = mid + 1u; }
                    else { hi_b = mid; }
                }
                uint32_t best_lo = 0u, best_hi = 0u, best_span = 0u;
                uint32_t cur_lo = UINT32_MAX;
                uint32_t step = 1u;
                if (nb > 1000u) {
                    uint32_t end_lo = lo_b, end_hi = nb;
                    while (end_lo < end_hi) {
                        uint32_t mid = end_lo + (end_hi - end_lo) / 2u;
                        if (bb_start[mid] < ivs[i].end) { end_lo = mid + 1u; }
                        else { end_hi = mid; }
                    }
                    uint32_t bspan = end_lo > lo_b ? (end_lo - lo_b) : 0u;
                    if (bspan > max_probes * 2u && bspan > 256u) {
                        step = bspan / 256u;
                    }
                }
                for (uint32_t b = lo_b; b < nb; b++) {
                    if (bb_start[b] >= ivs[i].end) { break; }
                    bool dead = (bb_start[b] > ivs[i].start && bb_end[b] < ivs[i].end &&
                                 !bitset_test(live_in + (size_t)b * words, gidx) &&
                                 !bitset_test(live_out + (size_t)b * words, gidx));
                    if (dead) {
                        if (cur_lo == UINT32_MAX) { cur_lo = bb_start[b]; }
                        uint32_t span = bb_end[b] - cur_lo;
                        if (span > best_span) {
                            best_span = span;
                            best_lo = cur_lo;
                            best_hi = bb_end[b];
                        }
                    } else {
                        cur_lo = UINT32_MAX;
                        if (step > 1u && b + step < nb) { b += step - 1u; }
                    }
                }
                if (best_span >= 12u) {
                    ivs[i].hole_start = best_lo;
                    ivs[i].hole_end = best_hi;
                }
            }
        }
    }

    /* Exact per-block liveness call-crossing & call-touching analysis (avoids poisoning
     * caller-saved registers across lifetime holes in large VM/switch dispatchers!). */
    uint8_t *exact_crosses = (call_cnt > 0u) ? ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, ninst) : NULL;
    uint8_t *exact_no_abi = (call_cnt > 0u) ? ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, ninst) : NULL;
    if (call_cnt > 0u) {
        uint32_t *bb_first_call = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, nb);
        uint32_t *bb_last_call = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, nb);
        memset(bb_first_call, 0xff, sizeof(uint32_t) * nb);
        for (uint32_t ci = 0u; ci < call_cnt; ci++) {
            uint32_t cid = call_id[ci];
            uint32_t cb = fn->insts[cid].block_id;
            uint32_t cpos = call_pos[ci];
            if (cpos < bb_first_call[cb]) { bb_first_call[cb] = cpos; }
            if (cpos > bb_last_call[cb]) { bb_last_call[cb] = cpos; }
            const ZeusIrInst *cins = &fn->insts[cid];
            exact_no_abi[alias[cid]] = 1u;
            if (cins->op != IR_CALL) { continue; }
            if (cins->sym.ptr == NULL && cins->a < ninst) {
                exact_no_abi[alias[cins->a]] = 1u;
            }
            if (cins->call_ret_ptr < ninst) {
                uint32_t rp = alias[cins->call_ret_ptr];
                exact_no_abi[rp] = 1u;
                if (cins->call->ret_abi.kind != ABI_STRUCT_INDIRECT) {
                    /* ABI_STRUCT_REGS / ABI_STRUCT_HFA / ABI_X87_F80 load call_ret_ptr
                     * AFTER the call instruction to store returned register values into it,
                     * so call_ret_ptr MUST be treated as live across the call. */
                    exact_crosses[rp] = 1u;
                }
            }
            for (uint32_t k = 0u; k < cins->arg_count; k++) {
                uint32_t av = fn->arg_pool[cins->arg_start + k];
                if (av < ninst) { exact_no_abi[alias[av]] = 1u; }
            }
        }
        for (uint32_t cb = 0u; cb < nb; cb++) {
            if (bb_first_call[cb] == UINT32_MAX) { continue; }
            uint32_t first_c = bb_first_call[cb];
            uint32_t last_c = bb_last_call[cb];
            /* Any value live-out of cb (including PHI incoming args leaving cb!) crosses a call
             * if it was defined outside cb OR defined in cb strictly before last_c. */
            if (g_cnt > 0u) {
                const uint64_t *lo = live_out + (size_t)cb * words;
                for (uint32_t w = 0u; w < words; w++) {
                    uint64_t bits = lo[w];
                    while (bits != 0u) {
                        uint32_t bit = ctz64_c11(bits);
                        bits &= ~(UINT64_C(1) << bit);
                        uint32_t v = g_to_val[w * 64u + bit];
                        if (fn->insts[v].block_id != cb || inst_pos[v] < last_c) {
                            exact_crosses[v] = 1u;
                            exact_no_abi[v] = 1u;
                        }
                    }
                }
            }
            /* Any value read in cb strictly after a call (inst_pos[u] > first_c) crosses a call
             * if defined outside cb or before the latest call strictly preceding u. */
            uint32_t prev_cpos = 0u;
            for (uint32_t cur = fn->blocks[cb].first_inst; cur != ZEUS_IR_NONE;
                 cur = fn->insts[cur].next_inst) {
                uint32_t upos = inst_pos[cur];
                if (prev_cpos > 0u) {
                    const ZeusIrInst *ins = &fn->insts[cur];
                    if (ins->op == IR_CALL) {
                        if (ins->sym.ptr == NULL && ins->a < ninst) {
                            uint32_t v = alias[ins->a];
                            if (fn->insts[v].block_id != cb || inst_pos[v] < prev_cpos) {
                                exact_crosses[v] = 1u;
                                exact_no_abi[v] = 1u;
                            }
                        }
                        if (ins->call_ret_ptr < ninst) {
                            uint32_t v = alias[ins->call_ret_ptr];
                            if (fn->insts[v].block_id != cb || inst_pos[v] < prev_cpos) {
                                exact_crosses[v] = 1u;
                                exact_no_abi[v] = 1u;
                            }
                        }
                        for (uint32_t k = 0u; k < ins->arg_count; k++) {
                            uint32_t av = fn->arg_pool[ins->arg_start + k];
                            if (av < ninst) {
                                uint32_t v = alias[av];
                                if (fn->insts[v].block_id != cb || inst_pos[v] < prev_cpos) {
                                    exact_crosses[v] = 1u;
                                    exact_no_abi[v] = 1u;
                                }
                            }
                        }
                    } else if (ins->op == IR_BR || ins->op == IR_SWITCH ||
                               ins->op == IR_INDIRECT_BR || ins->op == IR_RET) {
                        if (ins->a < ninst) {
                            uint32_t v = alias[ins->a];
                            if (fn->insts[v].block_id != cb || inst_pos[v] < prev_cpos) {
                                exact_crosses[v] = 1u;
                                exact_no_abi[v] = 1u;
                            }
                        }
                    } else if (ins->op != IR_PHI && ins->op != IR_JMP && ins->op != IR_ALLOCA &&
                               ins->op != IR_ARG && ins->op != IR_CONST_I && ins->op != IR_CONST_F &&
                               ins->op != IR_SYM_ADDR && ins->op != IR_GLOBAL_ADDR && ins->op != IR_TLS_ADDR) {
                        uint32_t ops[3] = {ins->a, ins->b, ins->c};
                        for (uint32_t oi = 0u; oi < 3u; oi++) {
                            if (ops[oi] < ninst) {
                                uint32_t v = alias[ops[oi]];
                                if (fn->insts[v].block_id != cb || inst_pos[v] < prev_cpos) {
                                    exact_crosses[v] = 1u;
                                    exact_no_abi[v] = 1u;
                                }
                            }
                        }
                    }
                }
                if ((fn->insts[cur].op == IR_CALL &&
                     zeus_match_inline_math_call(fn, &fn->insts[cur], target, inline_math_mask) == 0) ||
                    fn->insts[cur].op == IR_TLS_ADDR) {
                    prev_cpos = upos;
                }
            }
            (void)first_c;
        }
        /* Propagate exact flags from every coalesced member to its root */
        for (uint32_t i = 0u; i < ninst; i++) {
            if (exact_crosses[i] || exact_no_abi[i]) {
                uint32_t r = coalesce_root(coalesced_to, i);
                exact_crosses[r] |= exact_crosses[i];
                exact_no_abi[r] |= exact_no_abi[i];
            }
        }
    }

    /* Compute PHI register preference hints (eliminates redundant exit-PHI mov/trampoline stubs!) */
    if (phi_cnt > 0u) {
        for (uint32_t b = 0u; b < nb; b++) {
            for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                 cur = fn->insts[cur].next_inst) {
                const ZeusIrInst *phi = &fn->insts[cur];
                if (phi->op != IR_PHI) { break; }
                if (!allocable[cur]) { continue; }
                uint32_t root = coalesce_root(coalesced_to, cur);
                if (ivs[root].hint_val != ZEUS_IR_NONE) { continue; }
                uint32_t best_h = ZEUS_IR_NONE;
                uint32_t best_cnt = 0u;
                for (uint32_t k = 0u; k < phi->arg_count; k += 2u) {
                    uint32_t pv = fn->arg_pool[phi->arg_start + k + 1u];
                    if (pv >= ninst) { continue; }
                    uint32_t pr = coalesce_root(coalesced_to, alias[pv]);
                    if (pr == root || !allocable[pr] || out->is_fp[pr] != out->is_fp[root]) {
                        continue;
                    }
                    if (ivs[pr].start >= ivs[root].start) { continue; }
                    uint32_t cnt = 1u;
                    for (uint32_t j = k + 2u; j < phi->arg_count; j += 2u) {
                        uint32_t qv = fn->arg_pool[phi->arg_start + j + 1u];
                        if (qv < ninst && coalesce_root(coalesced_to, alias[qv]) == pr) { cnt++; }
                    }
                    if (cnt > best_cnt) {
                        best_cnt = cnt;
                        best_h = pr;
                    }
                }
                if (best_h != ZEUS_IR_NONE) {
                    ivs[root].hint_val = best_h;
                }
            }
        }
    }

    /* Two-address FP/SIMD operand hinting for x86_64: prefer reusing a dying LHS operand's
     * XMM register (especially on non-commutative FSUB/FDIV/VSUB/VFDIV where there is no
     * 3-address LEA equivalent) to eliminate movapd copies! */
    if (is_x64) {
        for (uint32_t b = 0u; b < nb; b++) {
            for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                 cur = fn->insts[cur].next_inst) {
                if (!allocable[cur] || coalesced_to[cur] != ZEUS_IR_NONE || !out->is_fp[cur]) {
                    continue;
                }
                if (ivs[cur].hint_val != ZEUS_IR_NONE &&
                    ivs[ivs[cur].hint_val].end <= ivs[cur].start) {
                    continue;
                }
                const ZeusIrInst *ins = &fn->insts[cur];
                ZeusIrOp op = (ZeusIrOp)ins->op;
                bool is_2addr = false;
                bool is_comm = false;
                switch (op) {
                    case IR_FADD: case IR_FMUL:
                    case IR_VADD: case IR_VMUL: case IR_VAND: case IR_VOR: case IR_VXOR:
                    case IR_VSMIN: case IR_VSMAX: case IR_VUMIN: case IR_VUMAX:
                        is_2addr = true;
                        is_comm = true;
                        break;
                    case IR_FSUB: case IR_FDIV:
                    case IR_VSUB: case IR_VFDIV:
                        is_2addr = true;
                        is_comm = false;
                        break;
                    default:
                        break;
                }
                if (!is_2addr) { continue; }
                /* For FMA3 candidates (IR_VADD/FADD consuming an immediately preceding MUL),
                 * hint destination to the accumulator operand so vfmadd231* needs 0 movs! */
                if ((op == IR_VADD || op == IR_FADD) && ins->prev_inst != ZEUS_IR_NONE) {
                    const ZeusIrInst *pi = &fn->insts[ins->prev_inst];
                    if ((op == IR_VADD && pi->op == IR_VMUL) ||
                        (op == IR_FADD && pi->op == IR_FMUL)) {
                        uint32_t acc = (ins->a == ins->prev_inst) ? ins->b
                                     : ((ins->b == ins->prev_inst) ? ins->a : ZEUS_IR_NONE);
                        if (acc < ninst) {
                            uint32_t racc = coalesce_root(coalesced_to, alias[acc]);
                            if (racc != cur && allocable[racc] && out->is_fp[racc] == out->is_fp[cur] &&
                                ivs[racc].start < ivs[cur].start && ivs[racc].end <= ivs[cur].start) {
                                ivs[cur].hint_val = racc;
                                continue;
                            }
                        }
                    }
                }
                if (ins->a < ninst) {
                    uint32_t ra = coalesce_root(coalesced_to, alias[ins->a]);
                    if (ra != cur && allocable[ra] && out->is_fp[ra] == out->is_fp[cur] &&
                        ivs[ra].start < ivs[cur].start && ivs[ra].end <= ivs[cur].start) {
                        ivs[cur].hint_val = ra;
                        continue;
                    }
                }
                if (is_comm && ins->b < ninst) {
                    uint32_t rb = coalesce_root(coalesced_to, alias[ins->b]);
                    if (rb != cur && allocable[rb] && out->is_fp[rb] == out->is_fp[cur] &&
                        ivs[rb].start < ivs[cur].start && ivs[rb].end <= ivs[cur].start) {
                        ivs[cur].hint_val = rb;
                    }
                }
            }
        }
    }

    /* Two-address ALU operand hinting for RV64C: reusing a dying operand's register
     * turns 32-bit ADD/SUB/AND/OR/XOR/SHL/SRL/SRA/ADDI/ADDIW into 16-bit C.* ops! */
    if (is_rv64) {
        for (uint32_t b = 0u; b < nb; b++) {
            for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                 cur = fn->insts[cur].next_inst) {
                if (!allocable[cur] || coalesced_to[cur] != ZEUS_IR_NONE || out->is_fp[cur]) {
                    continue;
                }
                if (ivs[cur].hint_val != ZEUS_IR_NONE &&
                    ivs[ivs[cur].hint_val].end <= ivs[cur].start) {
                    continue;
                }
                const ZeusIrInst *ins = &fn->insts[cur];
                ZeusIrOp op = (ZeusIrOp)ins->op;
                bool is_2addr = false, is_comm = false;
                switch (op) {
                    case IR_ADD: case IR_AND: case IR_OR: case IR_XOR:
                        is_2addr = true; is_comm = true; break;
                    case IR_SUB: case IR_SHL: case IR_LSHR: case IR_ASHR:
                        is_2addr = true; is_comm = false; break;
                    default: break;
                }
                if (!is_2addr) { continue; }
                if (ins->a < ninst) {
                    uint32_t ra = coalesce_root(coalesced_to, alias[ins->a]);
                    if (ra != cur && allocable[ra] && !out->is_fp[ra] &&
                        ivs[ra].start < ivs[cur].start && ivs[ra].end <= ivs[cur].start) {
                        ivs[cur].hint_val = ra;
                        continue;
                    }
                }
                if (is_comm && ins->b < ninst) {
                    uint32_t rb = coalesce_root(coalesced_to, alias[ins->b]);
                    if (rb != cur && allocable[rb] && !out->is_fp[rb] &&
                        ivs[rb].start < ivs[cur].start && ivs[rb].end <= ivs[cur].start) {
                        ivs[cur].hint_val = rb;
                    }
                }
            }
        }
    }

    /* Find earliest IR_CALL position so leaf / pre-call scalar GP IR_ARG intervals can stay
     * directly in their incoming ABI register (x0..x7) with ZERO prologue mov instructions! */
    uint32_t first_call_pos = UINT32_MAX;
    for (uint32_t ci = 0u; ci < call_cnt; ci++) {
        if (call_pos[ci] < first_call_pos) { first_call_pos = call_pos[ci]; }
    }
    uint32_t in_gp_lim = 0u;
    bool fn_uses_x8 = (fn->ret_abi.kind == ABI_STRUCT_INDIRECT);
    bool simple_scalar_args = (!fn->is_variadic && !fn_uses_x8 && fn->param_count <= 8u);
    uint8_t param_gp_reg[8];
    memset(param_gp_reg, 0xff, sizeof(param_gp_reg));
    if (fn->is_variadic || fn->param_count > 8u) {
        in_gp_lim = 8u;
    } else {
        for (uint32_t pi = 0u; pi < fn->param_count; pi++) {
            if (fn->param_abis[pi].kind != ABI_SCALAR) {
                if (arch == RA_ARM64 && fn->param_abis[pi].kind == ABI_STRUCT_INDIRECT &&
                    in_gp_lim < 8u) {
                    /* ARM64 passes ABI_STRUCT_INDIRECT as a single GP pointer in x0..x7 */
                    param_gp_reg[pi] = (uint8_t)in_gp_lim;
                    in_gp_lim++;
                    continue;
                }
                if (arch == RA_ARM64 && fn->param_abis[pi].kind == ABI_STRUCT_REGS) {
                    uint32_t nregs = (fn->param_abis[pi].size <= 8u) ? 1u : 2u;
                    if (target != NULL && target->abi != ZEUS_ABI_ARM64_DARWIN &&
                        fn->param_abis[pi].align >= 16u && (in_gp_lim & 1u) != 0u) {
                        in_gp_lim++;
                    }
                    if (in_gp_lim + nregs <= 8u) {
                        param_gp_reg[pi] = (uint8_t)in_gp_lim;
                        in_gp_lim += nregs;
                        continue;
                    }
                }
                in_gp_lim = 8u;
                simple_scalar_args = false;
                break;
            }
            if (!zeus_ir_type_is_float(fn->param_types[pi])) {
                param_gp_reg[pi] = (uint8_t)in_gp_lim;
                in_gp_lim++;
            }
        }
    }

    uint32_t preassigned_abi_mask = 0u;
    uint32_t preassigned_rv_fp_mask = 0u;
    if (is_rv64 && simple_scalar_args && call_cnt == 0u && fn->block_count > 0u) {
        /* Leaf RV64 functions: keep incoming scalar GP (a0..a7) & FP (fa0..fa7) params
         * directly in their ABI registers (zero prologue moves + RVC prime regs a0..a5!). */
        uint32_t in_fp_idx = 0u;
        uint8_t param_fp_reg[8];
        memset(param_fp_reg, 0xff, sizeof(param_fp_reg));
        for (uint32_t pi = 0u; pi < fn->param_count && pi < 8u; pi++) {
            if (zeus_ir_type_is_float(fn->param_types[pi]) && in_fp_idx < 8u) {
                param_fp_reg[pi] = (uint8_t)in_fp_idx++;
            }
        }
        for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op != IR_ARG || !allocable[cur]) { continue; }
            uint32_t root = coalesce_root(coalesced_to, cur);
            if (root != cur) { continue; }
            uint32_t pidx = (uint32_t)ins->imm_u64;
            if (pidx >= 8u) { continue; }
            bool conflict = false;
            for (uint32_t other = fn->blocks[0].first_inst; other != ZEUS_IR_NONE;
                 other = fn->insts[other].next_inst) {
                if (other != cur && fn->insts[other].op == IR_ARG &&
                    coalesce_root(coalesced_to, other) == root) {
                    conflict = true;
                    break;
                }
            }
            if (conflict) { continue; }
            if (ivs[cur].is_fp) {
                uint8_t fin = param_fp_reg[pidx];
                if (fin >= 8u) { continue; }
                uint32_t phys = 10u + (uint32_t)fin; /* fa0..fa7 = f10..f17 */
                if ((preassigned_rv_fp_mask & (1u << phys)) != 0u) { continue; }
                ivs[root].reg = (int8_t)phys;
                preassigned_rv_fp_mask |= (1u << phys);
            } else {
                uint8_t gin = param_gp_reg[pidx];
                if (gin >= 8u) { continue; }
                uint32_t phys = 10u + (uint32_t)gin; /* a0..a7 = x10..x17 */
                if ((preassigned_abi_mask & (1u << phys)) != 0u) { continue; }
                ivs[root].reg = (int8_t)phys;
                preassigned_abi_mask |= (1u << phys);
            }
        }
    }
    if (arch == RA_ARM64 && simple_scalar_args && fn->block_count > 0u) {
        for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op != IR_ARG || !allocable[cur] || ivs[cur].is_fp) { continue; }
            uint32_t root = coalesce_root(coalesced_to, cur);
            if (root != cur) { continue; }
            uint32_t pidx = (uint32_t)ins->imm_u64;
            if (pidx >= 8u || param_gp_reg[pidx] >= 8u) { continue; }
            if (fn->param_abis[pidx].kind == ABI_STRUCT_INDIRECT && ins->a != ZEUS_IR_NONE) {
                continue;
            }
            uint8_t r_in = param_gp_reg[pidx];
            if (fn->param_abis[pidx].kind == ABI_STRUCT_REGS) {
                if (ins->a != ZEUS_IR_NONE || ins->b >= 2u) { continue; }
                r_in = (uint8_t)(r_in + (uint8_t)ins->b);
                if (r_in >= 8u) { continue; }
            }
            /* Safe when not live across any call AND either strictly dead before the first
             * call, OR unmutated (!is_coalesce_dst) and never clobbered by ascending Pass-3
             * GP arg loading at any call that reads it (e.g. frameless tail-call leaves!). */
            if (exact_crosses != NULL && exact_crosses[root] != 0u) { continue; }
            if (ivs[root].end >= first_call_pos) {
                if (is_coalesce_dst[root]) { continue; }
                bool safe_calls = true;
                for (uint32_t ci = 0u; ci < call_cnt && safe_calls; ci++) {
                    const ZeusIrInst *cins = &fn->insts[call_id[ci]];
                    if (cins->op != IR_CALL) {
                        safe_calls = false;
                        break;
                    }
                    if (cins->sym.ptr == NULL && cins->a < ninst &&
                        coalesce_root(coalesced_to, alias[cins->a]) == root) {
                        safe_calls = false;
                        break;
                    }
                    if (cins->call_ret_ptr < ninst &&
                        coalesce_root(coalesced_to, alias[cins->call_ret_ptr]) == root) {
                        safe_calls = false;
                        break;
                    }
                    uint32_t gp_a = 0u;
                    bool non_scalar = cins->call->is_variadic;
                    for (uint32_t ai = 0u; ai < cins->arg_count; ai++) {
                        uint32_t av = fn->arg_pool[cins->arg_start + ai];
                        bool is_r = (av < ninst && coalesce_root(coalesced_to, alias[av]) == root);
                        if (non_scalar || cins->call->arg_abis[ai].kind != ABI_SCALAR) {
                            non_scalar = true;
                            if (is_r) { safe_calls = false; break; }
                            continue;
                        }
                        if (av < ninst && !zeus_ir_type_is_float(fn->insts[av].type)) {
                            if (is_r && (gp_a > r_in || gp_a >= 8u)) {
                                safe_calls = false;
                                break;
                            }
                            gp_a++;
                        } else if (is_r) {
                            safe_calls = false;
                            break;
                        }
                    }
                }
                if (!safe_calls) { continue; }
            }
            /* Ensure no other coalesced IR_ARG shares this root */
            bool conflict = false;
            for (uint32_t other = fn->blocks[0].first_inst; other != ZEUS_IR_NONE;
                 other = fn->insts[other].next_inst) {
                if (other != cur && fn->insts[other].op == IR_ARG &&
                    coalesce_root(coalesced_to, other) == root) {
                    conflict = true;
                    break;
                }
            }
            if (conflict) { continue; }
            if ((preassigned_abi_mask & (1u << r_in)) != 0u) { continue; }
            ivs[root].reg = (int8_t)r_in;
            preassigned_abi_mask |= (1u << r_in);
        }
    }
    if (arch == RA_ARM64 && fn->block_count > 0u) {
        for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            if (fn->insts[cur].op != IR_SRET_PTR || !allocable[cur]) { continue; }
            uint32_t root = coalesce_root(coalesced_to, cur);
            if (root != cur || is_coalesce_dst[root]) { continue; }
            if (exact_crosses != NULL && exact_crosses[root] != 0u) { continue; }
            if (ivs[root].end >= first_call_pos) { continue; }
            ivs[root].reg = 8;
        }
    }

    /* Separate GP and FP intervals and apply exact call-crossing flags */
    Interval **gp_list = ZEUS_ARENA_ALLOC_ARRAY(ar, Interval *, ninst);
    Interval **fp_list = ZEUS_ARENA_ALLOC_ARRAY(ar, Interval *, ninst);
    uint32_t gp_cnt = 0u, fp_cnt = 0u;

    for (uint32_t i = 0u; i < ninst; i++) {
        if (!allocable[i] || coalesced_to[i] != ZEUS_IR_NONE) { continue; }
        if (ivs[i].reg >= 0) { continue; } /* Already pre-assigned to incoming ABI reg x0..x7 */
        /* Intervals starting at 0 are prologue IR_ARG saves (must not clobber incoming x2..x8) */
        if (ivs[i].start == 0u || (exact_no_abi != NULL && exact_no_abi[i] != 0u)) {
            ivs[i].no_abi_regs = true;
        }
        if (exact_crosses != NULL && exact_crosses[i] != 0u) {
            ivs[i].crosses_call = true;
        }
        if (ivs[i].is_fp) { fp_list[fp_cnt++] = &ivs[i]; }
        else { gp_list[gp_cnt++] = &ivs[i]; }
    }

    if (is_x64) {
        bool is_win = (x64_target->abi == ZEUS_ABI_X86_64_WIN64);
        bool has_div = false, has_var_shift = false, has_va_arg = false;
        for (uint32_t i = 0u; i < ninst; i++) {
            const ZeusIrInst *ins = &fn->insts[i];
            ZeusIrOp op = (ZeusIrOp)ins->op;
            if (op == IR_SDIV || op == IR_SREM) {
                /* Signed div/rem by constant power of 2 in [2, 2^(bits-2)] lowers to shifts (no RDX) */
                bool pow2_shift = false;
                if ((ins->type == IR_I32 || ins->type == IR_I64) &&
                    ins->b < ninst && fn->insts[ins->b].op == IR_CONST_I) {
                    bool d64 = (ins->type == IR_I64);
                    uint32_t bits = d64 ? 64u : 32u;
                    uint64_t dv = d64 ? fn->insts[ins->b].imm_u64 : (uint32_t)fn->insts[ins->b].imm_u64;
                    if (dv > 1u && (dv & (dv - 1u)) == 0u && dv <= (UINT64_C(1) << (bits - 2u))) {
                        pow2_shift = true;
                    }
                }
                if (!pow2_shift) { has_div = true; }
            } else if (op == IR_UDIV || op == IR_UREM || op == IR_UMULH || op == IR_SMULH) {
                has_div = true;
            } else if ((op == IR_SHL || op == IR_LSHR || op == IR_ASHR || op == IR_ROTR) &&
                       (ins->b >= ninst || fn->insts[ins->b].op != IR_CONST_I)) {
                has_var_shift = true;
            } else if (op == IR_VA_ARG) {
                has_va_arg = true;
            }
        }
        /* Compute GP ABI registers touched by incoming params or outgoing calls so untouched
         * caller-saved GP regs can be promoted out of the no_abi_regs restriction! */
        static const uint8_t k_sysv_in[6] = {7u, 6u, 2u, 1u, 8u, 9u};
        static const uint8_t k_win_in[4] = {1u, 2u, 8u, 9u};
        uint32_t abi_used_mask = 0u;
        uint32_t max_abi_gp = is_win ? 4u : 6u;
        const uint8_t *abi_seq = is_win ? k_win_in : k_sysv_in;
        if (fn->is_variadic || fn->param_count > max_abi_gp) {
            for (uint32_t r = 0u; r < max_abi_gp; r++) { abi_used_mask |= (1u << abi_seq[r]); }
        } else {
            uint32_t gp_i = (fn->ret_abi.kind == ABI_STRUCT_INDIRECT) ? 1u : 0u;
            if (gp_i > 0u) { abi_used_mask |= (1u << abi_seq[0]); }
            for (uint32_t pi = 0u; pi < fn->param_count; pi++) {
                if (fn->param_abis[pi].kind != ABI_SCALAR) {
                    for (uint32_t r = 0u; r < max_abi_gp; r++) { abi_used_mask |= (1u << abi_seq[r]); }
                    break;
                }
                if (is_win) {
                    if (pi < 4u) { abi_used_mask |= (1u << abi_seq[pi]); }
                } else if (!zeus_ir_type_is_float(fn->param_types[pi])) {
                    if (gp_i < 6u) { abi_used_mask |= (1u << abi_seq[gp_i++]); }
                }
            }
        }
        for (uint32_t ci = 0u; ci < call_cnt; ci++) {
            const ZeusIrInst *cins = &fn->insts[call_id[ci]];
            if (cins->op != IR_CALL) {
                abi_used_mask |= (1u << 7u); /* TLS uses RDI on Darwin/Linux */
                continue;
            }
            if (cins->call->is_variadic || cins->arg_count > max_abi_gp) {
                for (uint32_t r = 0u; r < max_abi_gp; r++) { abi_used_mask |= (1u << abi_seq[r]); }
                continue;
            }
            uint32_t gp_i = (cins->call->ret_abi.kind == ABI_STRUCT_INDIRECT) ? 1u : 0u;
            if (gp_i > 0u) { abi_used_mask |= (1u << abi_seq[0]); }
            for (uint32_t ai = 0u; ai < cins->arg_count; ai++) {
                if (cins->call->arg_abis[ai].kind != ABI_SCALAR) {
                    for (uint32_t r = 0u; r < max_abi_gp; r++) { abi_used_mask |= (1u << abi_seq[r]); }
                    break;
                }
                if (is_win) {
                    if (ai < 4u) { abi_used_mask |= (1u << abi_seq[ai]); }
                } else {
                    uint32_t av = fn->arg_pool[cins->arg_start + ai];
                    if (av >= ninst || !zeus_ir_type_is_float(fn->insts[av].type)) {
                        if (gp_i < 6u) { abi_used_mask |= (1u << abi_seq[gp_i++]); }
                    }
                }
            }
        }

        uint8_t x64_gp_caller[6];
        uint32_t x64_gp_caller_cnt = 0u;
        uint8_t x64_gp_abi[6];
        uint32_t x64_gp_abi_cnt = 0u;
        uint8_t cand_regs[6];
        uint32_t cand_cnt = 0u;
        cand_regs[cand_cnt++] = 8u; /* R8 */
        cand_regs[cand_cnt++] = 9u; /* R9 */
        if (!is_win) {
            cand_regs[cand_cnt++] = 6u; /* RSI */
            cand_regs[cand_cnt++] = 7u; /* RDI */
        }
        if (!has_div && fn->ret_abi.kind != ABI_STRUCT_REGS) {
            cand_regs[cand_cnt++] = 2u; /* RDX */
        }
        if (!has_var_shift && !has_va_arg) {
            cand_regs[cand_cnt++] = 1u; /* RCX */
        }
        for (uint32_t r = 0u; r < cand_cnt; r++) {
            if ((abi_used_mask & (1u << cand_regs[r])) == 0u) {
                x64_gp_caller[x64_gp_caller_cnt++] = cand_regs[r];
            } else {
                x64_gp_abi[x64_gp_abi_cnt++] = cand_regs[r];
            }
        }
        uint8_t x64_gp_callee[7] = {3u, 12u, 13u, 14u, 15u, 6u, 7u};
        uint32_t x64_gp_callee_cnt = is_win ? 7u : 5u;

        static const uint8_t k_x64_sysv_fp_caller[] = {8u, 9u, 10u, 11u, 12u, 13u, 14u, 15u};
        static const uint8_t k_x64_sysv_fp_abi[] = {2u, 3u, 4u, 5u, 6u, 7u};
        static const uint8_t k_x64_win_fp_caller[] = {4u, 5u};
        static const uint8_t k_x64_win_fp_abi[] = {2u, 3u};

        linear_scan_class(gp_list, gp_cnt, ivs, ninst,
                          x64_gp_caller, x64_gp_caller_cnt,
                          x64_gp_abi, x64_gp_abi_cnt,
                          x64_gp_callee, x64_gp_callee_cnt, &out->callee_gp_mask);
        linear_scan_class(fp_list, fp_cnt, ivs, ninst,
                          is_win ? k_x64_win_fp_caller : k_x64_sysv_fp_caller,
                          is_win ? (uint32_t)ZEUS_ARRAY_LEN(k_x64_win_fp_caller)
                                 : (uint32_t)ZEUS_ARRAY_LEN(k_x64_sysv_fp_caller),
                          is_win ? k_x64_win_fp_abi : k_x64_sysv_fp_abi,
                          is_win ? (uint32_t)ZEUS_ARRAY_LEN(k_x64_win_fp_abi)
                                 : (uint32_t)ZEUS_ARRAY_LEN(k_x64_sysv_fp_abi),
                          NULL, 0u, &out->callee_fp_mask);
    } else if (is_rv64) {
        /* Reserve t0..t3 (x5, x6, x7, x28) as dedicated codegen scratch registers.
         * Promote unused ABI regs (a2..a7 / fa2..fa7 >= max(in, out)) into caller-saved,
         * prioritizing RVC prime registers (a2..a5 = x12..x15, fa2..fa5 = f12..f15) first! */
        uint32_t rv_in_fp_lim = 0u;
        if (fn->is_variadic || fn->param_count > 8u) {
            rv_in_fp_lim = 8u;
        } else {
            for (uint32_t pi = 0u; pi < fn->param_count; pi++) {
                if (fn->param_abis[pi].kind != ABI_SCALAR) { rv_in_fp_lim = 8u; break; }
                if (zeus_ir_type_is_float(fn->param_types[pi])) { rv_in_fp_lim++; }
            }
        }
        uint32_t rv_out_gp_lim = 0u, rv_out_fp_lim = 0u;
        for (uint32_t ci = 0u; ci < call_cnt; ci++) {
            const ZeusIrInst *cins = &fn->insts[call_id[ci]];
            if (cins->op != IR_CALL) {
                if (rv_out_gp_lim < 1u) { rv_out_gp_lim = 1u; }
                continue;
            }
            if (cins->call->is_variadic || cins->arg_count > 8u) {
                rv_out_gp_lim = 8u;
                rv_out_fp_lim = 8u;
                continue;
            }
            uint32_t ga = (cins->call->ret_abi.kind == ABI_STRUCT_INDIRECT) ? 1u : 0u;
            uint32_t fa = 0u;
            for (uint32_t ai = 0u; ai < cins->arg_count; ai++) {
                if (cins->call->arg_abis[ai].kind != ABI_SCALAR) { ga = 8u; fa = 8u; break; }
                uint32_t av = fn->arg_pool[cins->arg_start + ai];
                if (av < ninst && zeus_ir_type_is_float(fn->insts[av].type)) { fa++; }
                else { ga++; }
            }
            if (ga > rv_out_gp_lim) { rv_out_gp_lim = ga; }
            if (fa > rv_out_fp_lim) { rv_out_fp_lim = fa; }
        }
        uint32_t rv_in_gp_lim = in_gp_lim + (fn->ret_abi.kind == ABI_STRUCT_INDIRECT ? 1u : 0u);
        if (rv_in_gp_lim > 8u) { rv_in_gp_lim = 8u; }
        uint32_t gp_used_lim = (rv_in_gp_lim > rv_out_gp_lim) ? rv_in_gp_lim : rv_out_gp_lim;
        uint32_t fp_used_lim = (rv_in_fp_lim > rv_out_fp_lim) ? rv_in_fp_lim : rv_out_fp_lim;

        uint8_t rv_gp_caller[10], rv_gp_abi[6];
        uint32_t rv_gp_caller_cnt = 0u, rv_gp_abi_cnt = 0u;
        /* Put unused RVC prime regs a2..a5 (12..15) first, then a6..a7 (16..17), then t4..t6 */
        for (uint32_t r = 2u; r < 8u; r++) {
            uint32_t phys = 10u + r;
            if ((preassigned_abi_mask & (1u << phys)) != 0u) { continue; }
            if (r >= gp_used_lim) { rv_gp_caller[rv_gp_caller_cnt++] = (uint8_t)phys; }
            else { rv_gp_abi[rv_gp_abi_cnt++] = (uint8_t)phys; }
        }
        rv_gp_caller[rv_gp_caller_cnt++] = 29u; /* t4 */
        rv_gp_caller[rv_gp_caller_cnt++] = 30u; /* t5 */
        rv_gp_caller[rv_gp_caller_cnt++] = 31u; /* t6 */
        static const uint8_t k_rv64_gp_callee[] = {
            9u, 18u, 19u, 20u, 21u, 22u, 23u, 24u, 25u, 26u, 27u
        };

        uint8_t rv_fp_caller[16], rv_fp_abi[6];
        uint32_t rv_fp_caller_cnt = 0u, rv_fp_abi_cnt = 0u;
        for (uint32_t r = 2u; r < 8u; r++) {
            uint32_t phys = 10u + r;
            if ((preassigned_rv_fp_mask & (1u << phys)) != 0u) { continue; }
            if (r >= fp_used_lim) { rv_fp_caller[rv_fp_caller_cnt++] = (uint8_t)phys; }
            else { rv_fp_abi[rv_fp_abi_cnt++] = (uint8_t)phys; }
        }
        static const uint8_t k_rv64_ft_caller[] = { 3u, 4u, 5u, 6u, 7u, 28u, 29u, 30u, 31u };
        for (uint32_t k = 0u; k < (uint32_t)ZEUS_ARRAY_LEN(k_rv64_ft_caller); k++) {
            rv_fp_caller[rv_fp_caller_cnt++] = k_rv64_ft_caller[k];
        }
        static const uint8_t k_rv64_fp_callee[] = {
            8u, 9u, 18u, 19u, 20u, 21u, 22u, 23u, 24u, 25u, 26u, 27u
        };
        linear_scan_class(gp_list, gp_cnt, ivs, ninst,
                          rv_gp_caller, rv_gp_caller_cnt,
                          rv_gp_abi, rv_gp_abi_cnt,
                          k_rv64_gp_callee, (uint32_t)ZEUS_ARRAY_LEN(k_rv64_gp_callee),
                          &out->callee_gp_mask);
        linear_scan_class(fp_list, fp_cnt, ivs, ninst,
                          rv_fp_caller, rv_fp_caller_cnt,
                          rv_fp_abi, rv_fp_abi_cnt,
                          k_rv64_fp_callee, (uint32_t)ZEUS_ARRAY_LEN(k_rv64_fp_callee),
                          &out->callee_fp_mask);
    } else {
        /* Expand caller-saved GP pool: any ABI reg x2..x7 >= max(in_gp, out_gp) and x8 (when no sret)
         * can NEVER be clobbered by prologue param saves or call arg loading, so promote them into
         * the unconditional caller-saved pool (eliminates callee-saved spills in tail-call/helper fns)! */
        uint32_t out_gp_lim = 0u;
        bool call_uses_x8 = false;
        for (uint32_t ci = 0u; ci < call_cnt; ci++) {
            const ZeusIrInst *cins = &fn->insts[call_id[ci]];
            if (cins->op != IR_CALL) {
                if (out_gp_lim < 1u) { out_gp_lim = 1u; }
                continue;
            }
            if (cins->call->ret_abi.kind == ABI_STRUCT_INDIRECT) {
                call_uses_x8 = true;
            }
            if (cins->call->is_variadic || cins->arg_count > 8u) {
                out_gp_lim = 8u;
                continue;
            }
            uint32_t gp_a = 0u;
            for (uint32_t ai = 0u; ai < cins->arg_count; ai++) {
                if (cins->call->arg_abis[ai].kind != ABI_SCALAR) {
                    gp_a = 8u;
                    break;
                }
                uint32_t av = fn->arg_pool[cins->arg_start + ai];
                if (av >= ninst || !zeus_ir_type_is_float(fn->insts[av].type)) {
                    gp_a++;
                }
            }
            if (gp_a > out_gp_lim) { out_gp_lim = gp_a; }
        }
        uint32_t safe_abi_start = in_gp_lim > out_gp_lim ? in_gp_lim : out_gp_lim;
        if (safe_abi_start < 2u) { safe_abi_start = 2u; }

        uint8_t dyn_caller[14];
        uint32_t dyn_caller_cnt = 0u;
        for (uint32_t r = 0u; r < (uint32_t)ZEUS_ARRAY_LEN(k_gp_caller); r++) {
            dyn_caller[dyn_caller_cnt++] = k_gp_caller[r];
        }
        uint8_t dyn_abi[8];
        uint32_t dyn_abi_cnt = 0u;
        if (call_cnt == 0u && !fn->is_variadic && fn->ret_abi.kind != ABI_STRUCT_REGS &&
            in_gp_lim <= 1u && (preassigned_abi_mask & (1u << 1)) == 0u) {
            dyn_caller[dyn_caller_cnt++] = 1u;
        }
        for (uint32_t r = 2u; r <= 7u; r++) {
            if ((preassigned_abi_mask & (1u << r)) != 0u) { continue; }
            if (r >= safe_abi_start) {
                dyn_caller[dyn_caller_cnt++] = (uint8_t)r;
            } else {
                dyn_abi[dyn_abi_cnt++] = (uint8_t)r;
            }
        }
        if (!fn_uses_x8 && !call_uses_x8) {
            dyn_caller[dyn_caller_cnt++] = 8u;
        } else if (!fn_uses_x8) {
            dyn_abi[dyn_abi_cnt++] = 8u;
        }

        /* Expand caller-saved FP/SIMD pool: any ABI reg v3..v7 >= max(3, in_fp, out_fp)
         * can NEVER be clobbered by prologue param saves or call arg loading, giving 5 extra
         * 128-bit NEON registers (v3..v7) with zero callee-save prologue overhead! */
        uint32_t in_fp_lim = 0u;
        if (fn->is_variadic || fn->param_count > 8u) {
            in_fp_lim = 8u;
        } else {
            for (uint32_t pi = 0u; pi < fn->param_count; pi++) {
                if (fn->param_abis[pi].kind == ABI_STRUCT_HFA) {
                    in_fp_lim += fn->param_abis[pi].hfa_count;
                } else if (fn->param_abis[pi].kind != ABI_SCALAR) {
                    in_fp_lim = 8u;
                    break;
                } else if (zeus_ir_type_is_float(fn->param_types[pi])) {
                    in_fp_lim++;
                }
            }
        }
        uint32_t out_fp_lim = 0u;
        for (uint32_t ci = 0u; ci < call_cnt; ci++) {
            const ZeusIrInst *cins = &fn->insts[call_id[ci]];
            if (cins->op != IR_CALL) { continue; }
            if (cins->call->is_variadic) {
                /* On Linux/Win variadics may pass floats in v0..v7 (Darwin passes on stack) */
                if (target == NULL || target->abi != ZEUS_ABI_ARM64_DARWIN) {
                    out_fp_lim = 8u;
                    continue;
                }
            }
            if (cins->arg_count > 8u) {
                out_fp_lim = 8u;
                continue;
            }
            uint32_t fp_a = 0u;
            for (uint32_t ai = 0u; ai < cins->arg_count; ai++) {
                if (cins->call->is_variadic && ai >= cins->call->fixed_arg_count) {
                    break;
                }
                if (cins->call->arg_abis[ai].kind == ABI_STRUCT_HFA) {
                    fp_a += cins->call->arg_abis[ai].hfa_count;
                } else if (cins->call->arg_abis[ai].kind != ABI_SCALAR) {
                    fp_a = 8u;
                    break;
                } else {
                    uint32_t av = fn->arg_pool[cins->arg_start + ai];
                    if (av < ninst && zeus_ir_type_is_float(fn->insts[av].type)) {
                        fp_a++;
                    }
                }
            }
            if (fp_a > out_fp_lim) { out_fp_lim = fp_a; }
        }
        uint32_t safe_fp_start = in_fp_lim > out_fp_lim ? in_fp_lim : out_fp_lim;
        if (safe_fp_start < 3u) { safe_fp_start = 3u; }

        uint8_t dyn_fp_caller[24];
        uint32_t dyn_fp_caller_cnt = 0u;
        for (uint32_t r = 0u; r < (uint32_t)ZEUS_ARRAY_LEN(k_fp_caller); r++) {
            dyn_fp_caller[dyn_fp_caller_cnt++] = k_fp_caller[r];
        }
        uint8_t dyn_fp_abi[8];
        uint32_t dyn_fp_abi_cnt = 0u;
        for (uint32_t r = 3u; r <= 7u; r++) {
            if (r >= safe_fp_start) {
                dyn_fp_caller[dyn_fp_caller_cnt++] = (uint8_t)r;
            } else {
                dyn_fp_abi[dyn_fp_abi_cnt++] = (uint8_t)r;
            }
        }

        uint32_t gp_callee_cnt = fn->has_dyn_alloca
                                     ? (uint32_t)ZEUS_ARRAY_LEN(k_gp_callee) - 1u /* reserve x28 as fixed FP base */
                                     : (uint32_t)ZEUS_ARRAY_LEN(k_gp_callee);
        linear_scan_class(gp_list, gp_cnt, ivs, ninst, dyn_caller, dyn_caller_cnt,
                          dyn_abi, dyn_abi_cnt,
                          k_gp_callee, gp_callee_cnt, &out->callee_gp_mask);
        linear_scan_class(fp_list, fp_cnt, ivs, ninst, dyn_fp_caller, dyn_fp_caller_cnt,
                          dyn_fp_abi, dyn_fp_abi_cnt,
                          k_fp_callee, (uint32_t)ZEUS_ARRAY_LEN(k_fp_callee), &out->callee_fp_mask);
    }

    for (uint32_t i = 0u; i < ninst; i++) {
        uint32_t a = (is_x64 || is_rv64) ? alias[i] : i;
        uint32_t r = coalesce_root(coalesced_to, a);
        out->reg[i] = ivs[r].reg;
    }

    /* 5. Linear-scan spill-slot coloring: reuse dead stack slots across disjoint intervals
     *    (strict `slot_end[s] < iv->start` guarantees zero overlap at shared edges/insts). */
    Interval **spill_list = ZEUS_ARENA_ALLOC_ARRAY(ar, Interval *, ninst);
    uint32_t spill_cnt = 0u;
    for (uint32_t i = 0u; i < ninst; i++) {
        if (coalesced_to[i] != ZEUS_IR_NONE) { continue; }
        if (ivs[i].reg >= 0 || !allocable[i]) { continue; }
        ZeusIrOp op = fn->insts[i].op;
        if (op == IR_CONST_I || op == IR_CONST_F ||
            op == IR_SYM_ADDR || op == IR_GLOBAL_ADDR || op == IR_TLS_ADDR) { continue; }
        spill_list[spill_cnt++] = &ivs[i];
    }
    if (spill_cnt > 0u) {
        if (spill_cnt > 1u) {
            qsort(spill_list, spill_cnt, sizeof(Interval *), cmp_interval_start);
        }
        SpillHeapNode *heap = ZEUS_ARENA_ALLOC_ARRAY(ar, SpillHeapNode, spill_cnt);
        uint32_t *root_slot = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, ninst);
        memset(root_slot, 0xff, sizeof(uint32_t) * ninst);
        uint32_t used_slots = 0u;
        for (uint32_t i = 0u; i < spill_cnt; i++) {
            const Interval *iv = spill_list[i];
            uint32_t chosen = UINT32_MAX;
            if (used_slots > 0u && heap[0].end < iv->start) {
                chosen = heap[0].slot;
                heap[0].end = iv->end;
                /* Sift down in O(log S) */
                uint32_t idx = 0u;
                for (;;) {
                    uint32_t left = (idx << 1) + 1u;
                    if (left >= used_slots) { break; }
                    uint32_t best = left;
                    uint32_t right = left + 1u;
                    if (right < used_slots && spill_heap_less(heap[right], heap[left])) {
                        best = right;
                    }
                    if (!spill_heap_less(heap[best], heap[idx])) { break; }
                    SpillHeapNode tmp = heap[idx];
                    heap[idx] = heap[best];
                    heap[best] = tmp;
                    idx = best;
                }
            } else {
                chosen = used_slots++;
                uint32_t idx = chosen;
                heap[idx].end = iv->end;
                heap[idx].slot = chosen;
                /* Sift up in O(log S) */
                while (idx > 0u) {
                    uint32_t parent = (idx - 1u) >> 1;
                    if (!spill_heap_less(heap[idx], heap[parent])) { break; }
                    SpillHeapNode tmp = heap[idx];
                    heap[idx] = heap[parent];
                    heap[parent] = tmp;
                    idx = parent;
                }
            }
            root_slot[iv->inst_id] = chosen;
        }
        out->spill_slot_count = used_slots;
        for (uint32_t i = 0u; i < ninst; i++) {
            uint32_t a = (is_x64 || is_rv64) ? alias[i] : i;
            uint32_t r = coalesce_root(coalesced_to, a);
            out->spill_slot[i] = root_slot[r];
        }
    }

    if (scratch == NULL) {
        zeus_arena_free(&local_arena);
    }
    return true;
}

bool zeus_regalloc_arm64(const ZeusIrFunc *fn, const ZeusTarget *target,
                        uint16_t inline_math_mask, ZeusArena *scratch, ZeusRegAlloc *out) {
    return regalloc_run(fn, RA_ARM64, target, inline_math_mask, scratch, out);
}

bool zeus_regalloc_x86_64(const ZeusIrFunc *fn, const ZeusTarget *target,
                         uint16_t inline_math_mask, ZeusArena *scratch, ZeusRegAlloc *out) {
    ZEUS_ASSERT(target != NULL);
    return regalloc_run(fn, RA_X86_64, target, inline_math_mask, scratch, out);
}

bool zeus_regalloc_rv64(const ZeusIrFunc *fn, const ZeusTarget *target,
                       uint16_t inline_math_mask, ZeusArena *scratch, ZeusRegAlloc *out) {
    ZEUS_ASSERT(target != NULL);
    return regalloc_run(fn, RA_RV64, target, inline_math_mask, scratch, out);
}

static bool ra_ver_err(ZeusDiagList *diags, const ZeusIrFunc *fn, const char *fmt, ...)
    ZEUS_PRINTF_LIKE(3, 4);

static bool ra_ver_err(ZeusDiagList *diags, const ZeusIrFunc *fn, const char *fmt, ...) {
    if (diags != NULL) {
        char buf[384];
        va_list ap;
        va_start(ap, fmt);
        (void)vsnprintf(buf, sizeof(buf), fmt, ap);
        va_end(ap);
        ZeusSourceLoc loc = {fn != NULL && fn->name.ptr != NULL ? fn->name.ptr : "<regalloc>",
                             fn != NULL ? fn->src_line : 0u, 1u, 0u, 0u};
        zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                       "regalloc verify error in '%s': %s",
                       fn != NULL && fn->name.ptr != NULL ? fn->name.ptr : "<anon>", buf);
    }
    return false;
}

static uint32_t ra_ver_alias(RaArch arch, const ZeusIrFunc *fn, uint32_t v) {
    if (v >= fn->inst_count) { return v; }
    ZeusIrOp op = (ZeusIrOp)fn->insts[v].op;
    if (arch == RA_X86_64) {
        return (op == IR_PTRTOINT || op == IR_INTTOPTR || op == IR_ZEXT)
                   ? x64_noop_alias(fn, v)
                   : v;
    }
    if (arch == RA_RV64) {
        return (op == IR_PTRTOINT || op == IR_INTTOPTR) ? rv64_noop_alias(fn, v) : v;
    }
    return (op == IR_PTRTOINT || op == IR_INTTOPTR || op == IR_ZEXT)
               ? arm64_noop_alias(fn, v)
               : v;
}

static bool ra_ver_is_clobber_call(const ZeusIrFunc *fn, const ZeusIrInst *ins,
                                   const ZeusTarget *target, uint16_t inline_math_mask) {
    if (ins->op == IR_TLS_ADDR) { return true; }
    if (ins->op == IR_CALL &&
        zeus_match_inline_math_call(fn, ins, target, inline_math_mask) == 0) {
        return true;
    }
    return false;
}

static void ra_ver_add_use_bit(uint32_t ninst, const uint32_t *alias, const uint32_t *val_to_v,
                               uint64_t *use_bits, const uint64_t *def_bits, uint32_t raw_v) {
    if (raw_v < ninst) {
        uint32_t cv = alias[raw_v];
        uint32_t vid = val_to_v[cv];
        if (vid != ZEUS_IR_NONE && !bitset_test(def_bits, vid)) {
            bitset_set(use_bits, vid);
        }
    }
}

static bool ra_ver_add_live_val(const ZeusIrFunc *fn, const ZeusRegAlloc *ra,
                                uint32_t ninst, const uint32_t *alias, const uint32_t *val_to_v,
                                uint64_t *live, uint32_t *gp_owner, uint32_t *fp_owner,
                                uint32_t *slot_owner, uint32_t raw_v, uint32_t bb,
                                const char *where, ZeusDiagList *diags) {
    if (raw_v >= ninst) { return true; }
    uint32_t v = alias[raw_v];
    uint32_t vid = val_to_v[v];
    if (vid == ZEUS_IR_NONE) { return true; }
    if (bitset_test(live, vid)) { return true; }
    bitset_set(live, vid);
    if (ra->reg[v] >= 0) {
        uint32_t r = (uint32_t)ra->reg[v];
        uint32_t *tab = ra->is_fp[v] ? fp_owner : gp_owner;
        if (tab[r] != ZEUS_IR_NONE && tab[r] != v) {
            return ra_ver_err(diags, fn,
                              "bb%u %s: live %s register %u conflict between v%u and v%u",
                              bb, where, ra->is_fp[v] ? "FP" : "GP", r, tab[r], v);
        }
        tab[r] = v;
    } else if (ra->spill_slot[v] != UINT32_MAX) {
        uint32_t sl = ra->spill_slot[v];
        if (slot_owner[sl] != ZEUS_IR_NONE && slot_owner[sl] != v) {
            return ra_ver_err(diags, fn,
                              "bb%u %s: live spill slot %u conflict between v%u and v%u",
                              bb, where, sl, slot_owner[sl], v);
        }
        slot_owner[sl] = v;
    }
    return true;
}

bool zeus_regalloc_verify(const ZeusIrFunc *fn, const ZeusTarget *target,
                          uint16_t inline_math_mask, const ZeusRegAlloc *ra,
                          ZeusDiagList *diags) {
    if (fn == NULL || target == NULL || ra == NULL) {
        return ra_ver_err(diags, fn, "null arguments to zeus_regalloc_verify");
    }
    uint32_t ninst = fn->inst_count;
    uint32_t nb = fn->block_count;
    if (ninst == 0u || nb == 0u) { return true; }
    if (ra->inst_count != ninst || ra->reg == NULL || ra->is_fp == NULL || ra->spill_slot == NULL) {
        return ra_ver_err(diags, fn, "malformed ZeusRegAlloc arrays (inst_count=%u vs %u)",
                          ra->inst_count, ninst);
    }

    RaArch arch = RA_ARM64;
    if (target->arch == ZEUS_ARCH_X86_64) { arch = RA_X86_64; }
    else if (target->arch == ZEUS_ARCH_RISCV64) { arch = RA_RV64; }
    else if (target->arch != ZEUS_ARCH_ARM64) { return true; }

    /* 1. Compute legal & callee-saved register masks for this target + function */
    uint32_t gp_legal_mask = 0u, fp_legal_mask = 0u;
    uint32_t gp_callee_mask = 0u, fp_callee_mask = 0u;
    if (arch == RA_ARM64) {
        /* Valid GP: x0..x8, x12..x15, x19..x28 (x18 reserved, x9..x11/x16..x17 scratch,
         * x29..x31 fp/lr/sp, x28 reserved when fn->has_dyn_alloca). */
        gp_legal_mask = 0x0000f1ffu | (0x3ffu << 19);
        if (fn->has_dyn_alloca) { gp_legal_mask &= ~(1u << 28); }
        gp_callee_mask = (0x3ffu << 19);
        if (fn->has_dyn_alloca) { gp_callee_mask &= ~(1u << 28); }
        /* Valid FP: v3..v31 (v0..v2 scratch/ABI); callee-saved: d8..d15. */
        fp_legal_mask = ~0x7u;
        fp_callee_mask = (0xffu << 8);
    } else if (arch == RA_X86_64) {
        bool is_win = (target->abi == ZEUS_ABI_X86_64_WIN64);
        bool has_div = false, has_var_shift = false, has_va_arg = false;
        for (uint32_t i = 0u; i < ninst; i++) {
            const ZeusIrInst *ins = &fn->insts[i];
            if (ins->block_id == ZEUS_IR_NONE) { continue; }
            ZeusIrOp op = (ZeusIrOp)ins->op;
            if (op == IR_SDIV || op == IR_SREM) {
                bool pow2_shift = false;
                if ((ins->type == IR_I32 || ins->type == IR_I64) &&
                    ins->b < ninst && fn->insts[ins->b].op == IR_CONST_I) {
                    bool d64 = (ins->type == IR_I64);
                    uint32_t bits = d64 ? 64u : 32u;
                    uint64_t dv = d64 ? fn->insts[ins->b].imm_u64 : (uint32_t)fn->insts[ins->b].imm_u64;
                    if (dv > 1u && (dv & (dv - 1u)) == 0u && dv <= (UINT64_C(1) << (bits - 2u))) {
                        pow2_shift = true;
                    }
                }
                if (!pow2_shift) { has_div = true; }
            } else if (op == IR_UDIV || op == IR_UREM || op == IR_UMULH || op == IR_SMULH) {
                has_div = true;
            } else if ((op == IR_SHL || op == IR_LSHR || op == IR_ASHR || op == IR_ROTR) &&
                       (ins->b >= ninst || fn->insts[ins->b].op != IR_CONST_I)) {
                has_var_shift = true;
            } else if (op == IR_VA_ARG) {
                has_va_arg = true;
            }
        }
        /* Valid GP: rcx(1), rdx(2), rbx(3), rsi(6), rdi(7), r8(8), r9(9), r12..r15(12..15) */
        gp_legal_mask = (1u << 1) | (1u << 2) | (1u << 3) | (1u << 6) | (1u << 7) |
                        (1u << 8) | (1u << 9) | (1u << 12) | (1u << 13) | (1u << 14) | (1u << 15);
        if (has_var_shift || has_va_arg) { gp_legal_mask &= ~(1u << 1); }
        if (has_div || fn->ret_abi.kind == ABI_STRUCT_REGS) { gp_legal_mask &= ~(1u << 2); }
        gp_callee_mask = (1u << 3) | (1u << 12) | (1u << 13) | (1u << 14) | (1u << 15);
        if (is_win) { gp_callee_mask |= (1u << 6) | (1u << 7); }
        /* Valid FP: xmm2..xmm15 on SysV, xmm2..xmm5 on Win64 (xmm6..15 reserved callee-saved!) */
        fp_legal_mask = is_win ? ((1u << 2) | (1u << 3) | (1u << 4) | (1u << 5))
                               : (0xfffcu);
        fp_callee_mask = 0u;
    } else {
        /* RV64: GP x9(s1), x10..x17(a0..a7), x18..x27(s2..s11), x29..x31(t4..t6).
         * Reserved: x0..x8 (zero,ra,sp,gp,tp,t0..t2,s0) and x28(t3). */
        gp_legal_mask = (1u << 9) | (0xffu << 10) | (0x3ffu << 18) | (0x7u << 29);
        gp_callee_mask = (1u << 9) | (0x3ffu << 18);
        /* FP: f3..f31 (f0..f2 scratch); callee-saved: fs0..fs11 (f8,f9,f18..f27). */
        fp_legal_mask = ~0x7u;
        fp_callee_mask = (1u << 8) | (1u << 9) | (0x3ffu << 18);
    }

    ZeusArena ver_ar;
    zeus_arena_init(&ver_ar, 16u * 1024u);
    bool ok = true;

    uint32_t *alias = ZEUS_ARENA_ALLOC_ARRAY(&ver_ar, uint32_t, ninst);
    uint32_t *val_to_v = ZEUS_ARENA_ALLOC_ARRAY(&ver_ar, uint32_t, ninst);
    uint32_t *v_to_val = ZEUS_ARENA_ALLOC_ARRAY(&ver_ar, uint32_t, ninst);
    uint32_t v_cnt = 0u;

    for (uint32_t i = 0u; i < ninst; i++) {
        alias[i] = ra_ver_alias(arch, fn, i);
        val_to_v[i] = ZEUS_IR_NONE;
    }

    /* 2. Per-value register legality, class consistency, callee-save mask, and spill-slot bounds */
    for (uint32_t i = 0u; i < ninst; i++) {
        int8_t r = ra->reg[i];
        uint32_t sl = ra->spill_slot[i];
        if (alias[i] != i) {
            if (arch == RA_ARM64 && (r >= 0 || sl != UINT32_MAX)) {
                ok = ra_ver_err(diags, fn, "noop alias v%u (-> v%u) has reg=%d slot=%u",
                                i, alias[i], (int)r, sl);
                goto done;
            }
            continue;
        }
        if (r >= 0 && sl != UINT32_MAX) {
            ok = ra_ver_err(diags, fn, "v%u has both physical reg %d and spill slot %u",
                            i, (int)r, sl);
            goto done;
        }
        if (sl != UINT32_MAX && sl >= ra->spill_slot_count) {
            ok = ra_ver_err(diags, fn, "v%u spill_slot %u >= spill_slot_count %u",
                            i, sl, ra->spill_slot_count);
            goto done;
        }
        if (r >= 0) {
            if (r >= 32) {
                ok = ra_ver_err(diags, fn, "v%u assigned out-of-range reg %d", i, (int)r);
                goto done;
            }
            uint32_t bit = (1u << (uint32_t)r);
            bool is_fp = (ra->is_fp[i] != 0u);
            uint32_t legal = is_fp ? fp_legal_mask : gp_legal_mask;
            if ((legal & bit) == 0u) {
                ok = ra_ver_err(diags, fn, "v%u assigned reserved/illegal %s reg %d",
                                i, is_fp ? "FP" : "GP", (int)r);
                goto done;
            }
            uint32_t cmask = is_fp ? fp_callee_mask : gp_callee_mask;
            if ((cmask & bit) != 0u) {
                uint32_t recorded = is_fp ? ra->callee_fp_mask : ra->callee_gp_mask;
                if ((recorded & bit) == 0u) {
                    ok = ra_ver_err(diags, fn,
                                    "v%u uses callee-saved %s reg %d missing from callee_%s_mask (0x%x)",
                                    i, is_fp ? "FP" : "GP", (int)r,
                                    is_fp ? "fp" : "gp", recorded);
                    goto done;
                }
            }
            if (arch == RA_ARM64 && is_fp && zeus_ir_type_is_vec((ZeusIrType)fn->insts[i].type) &&
                (fp_callee_mask & bit) != 0u) {
                ok = ra_ver_err(diags, fn, "128-bit vector v%u assigned callee-saved FP reg v%d",
                                i, (int)r);
                goto done;
            }
        }
        if (r >= 0 || sl != UINT32_MAX) {
            val_to_v[i] = v_cnt;
            v_to_val[v_cnt] = i;
            v_cnt++;
        }
    }
    if (v_cnt == 0u) { goto done; }

    /* 3. Independent exact CFG backward liveness over all allocated/spilled canonical values */
    uint32_t words = (v_cnt + 63u) / 64u;
    size_t total_words = (size_t)nb * (size_t)words;
    uint64_t *use_s = ZEUS_ARENA_NEW_ARRAY(&ver_ar, uint64_t, total_words);
    uint64_t *def_s = ZEUS_ARENA_NEW_ARRAY(&ver_ar, uint64_t, total_words);
    uint64_t *phi_def = ZEUS_ARENA_NEW_ARRAY(&ver_ar, uint64_t, total_words);
    uint64_t *live_in = ZEUS_ARENA_NEW_ARRAY(&ver_ar, uint64_t, total_words);
    uint64_t *live_out = ZEUS_ARENA_NEW_ARRAY(&ver_ar, uint64_t, total_words);

    for (uint32_t b = 0u; b < nb; b++) {
        uint64_t *ub = use_s + (size_t)b * words;
        uint64_t *db = def_s + (size_t)b * words;
        uint64_t *pb = phi_def + (size_t)b * words;
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            if (alias[cur] != cur) { continue; }
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op == IR_PHI) {
                uint32_t vid = val_to_v[cur];
                if (vid != ZEUS_IR_NONE) {
                    bitset_set(pb, vid);
                    bitset_set(db, vid);
                }
                for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                    uint32_t pbb = fn->arg_pool[ins->arg_start + k];
                    uint32_t pv = fn->arg_pool[ins->arg_start + k + 1u];
                    if (pbb < nb && pv < ninst) {
                        uint32_t vp = val_to_v[alias[pv]];
                        if (vp != ZEUS_IR_NONE) {
                            bitset_set(live_out + (size_t)pbb * words, vp);
                        }
                    }
                }
                continue;
            }
            if (ins->op == IR_CALL) {
                if (ins->sym.ptr == NULL) {
                    ra_ver_add_use_bit(ninst, alias, val_to_v, ub, db, ins->a);
                }
                if (ins->call_ret_ptr != ZEUS_IR_NONE) {
                    ra_ver_add_use_bit(ninst, alias, val_to_v, ub, db, ins->call_ret_ptr);
                }
                for (uint32_t k = 0u; k < ins->arg_count; k++) {
                    ra_ver_add_use_bit(ninst, alias, val_to_v, ub, db,
                                       fn->arg_pool[ins->arg_start + k]);
                }
            } else if (ins->op == IR_BR || ins->op == IR_SWITCH ||
                       ins->op == IR_INDIRECT_BR || ins->op == IR_RET) {
                ra_ver_add_use_bit(ninst, alias, val_to_v, ub, db, ins->a);
            } else if (ins->op != IR_JMP && ins->op != IR_ALLOCA && ins->op != IR_ARG &&
                       ins->op != IR_SRET_PTR && ins->op != IR_CONST_I &&
                       ins->op != IR_CONST_F && ins->op != IR_SYM_ADDR &&
                       ins->op != IR_GLOBAL_ADDR && ins->op != IR_TLS_ADDR &&
                       ins->op != IR_BLOCK_ADDR) {
                ra_ver_add_use_bit(ninst, alias, val_to_v, ub, db, ins->a);
                ra_ver_add_use_bit(ninst, alias, val_to_v, ub, db, ins->b);
                ra_ver_add_use_bit(ninst, alias, val_to_v, ub, db, ins->c);
            }
            uint32_t vid = val_to_v[cur];
            if (vid != ZEUS_IR_NONE) { bitset_set(db, vid); }
        }
    }

    bool changed = true;
    while (changed) {
        changed = false;
        for (uint32_t bi = nb; bi > 0u; bi--) {
            uint32_t b = bi - 1u;
            uint32_t last = fn->blocks[b].last_inst;
            uint64_t *lo = live_out + (size_t)b * words;
            uint64_t *li = live_in + (size_t)b * words;
            const uint64_t *ub = use_s + (size_t)b * words;
            const uint64_t *db = def_s + (size_t)b * words;
            if (last != ZEUS_IR_NONE) {
                const ZeusIrInst *term = &fn->insts[last];
                uint32_t ns = 0u;
                if (term->op == IR_JMP) { ns = 1u; }
                else if (term->op == IR_BR) { ns = 2u; }
                else if (term->op == IR_SWITCH) { ns = 1u + term->arg_count; }
                else if (term->op == IR_INDIRECT_BR) { ns = term->arg_count; }
                for (uint32_t s = 0u; s < ns; s++) {
                    uint32_t sb = ZEUS_IR_NONE;
                    if (term->op == IR_JMP) { sb = term->a; }
                    else if (term->op == IR_BR) { sb = (s == 0u) ? term->b : term->c; }
                    else if (term->op == IR_SWITCH) {
                        sb = (s == 0u) ? term->b : fn->arg_pool[term->arg_start + s - 1u];
                    } else {
                        sb = fn->arg_pool[term->arg_start + s];
                    }
                    if (sb >= nb) { continue; }
                    const uint64_t *s_in = live_in + (size_t)sb * words;
                    const uint64_t *s_phi = phi_def + (size_t)sb * words;
                    for (uint32_t w = 0u; w < words; w++) {
                        uint64_t add = s_in[w] & ~s_phi[w];
                        if ((lo[w] | add) != lo[w]) {
                            lo[w] |= add;
                            changed = true;
                        }
                    }
                }
            }
            for (uint32_t w = 0u; w < words; w++) {
                uint64_t nw = ub[w] | (lo[w] & ~db[w]);
                if (nw != li[w]) {
                    li[w] = nw;
                    changed = true;
                }
            }
        }
    }

    /* 4. Exact per-block reverse walk checking reg/spill interference & call-crossing clobbers */
    uint64_t *live = ZEUS_ARENA_ALLOC_ARRAY(&ver_ar, uint64_t, words);
    uint32_t *slot_owner = (ra->spill_slot_count > 0u)
                               ? ZEUS_ARENA_ALLOC_ARRAY(&ver_ar, uint32_t, ra->spill_slot_count)
                               : NULL;

    for (uint32_t b = 0u; b < nb; b++) {
        uint32_t gp_owner[32];
        uint32_t fp_owner[32];
        memset(gp_owner, 0xff, sizeof(gp_owner));
        memset(fp_owner, 0xff, sizeof(fp_owner));
        if (slot_owner != NULL) {
            memset(slot_owner, 0xff, sizeof(uint32_t) * ra->spill_slot_count);
        }
        memset(live, 0, sizeof(uint64_t) * words);

        /* Populate initial live set from live_out[b] */
        const uint64_t *lo = live_out + (size_t)b * words;
        for (uint32_t w = 0u; w < words; w++) {
            uint64_t bits = lo[w];
            while (bits != 0u) {
                uint32_t tz = ctz64_c11(bits);
                uint32_t vid = (w << 6) + tz;
                uint32_t v = v_to_val[vid];
                if (!ra_ver_add_live_val(fn, ra, ninst, alias, val_to_v, live,
                                         gp_owner, fp_owner, slot_owner, v, b,
                                         "live_out", diags)) {
                    ok = false;
                    goto done;
                }
                bits &= bits - 1u;
            }
        }

        /* Reverse walk over non-PHI instructions */
        for (uint32_t cur = fn->blocks[b].last_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].prev_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op == IR_PHI) { break; }
            if (alias[cur] != cur) { continue; }

            /* 4a. Call-crossing caller-save check (all values in live \ {cur}) */
            if (ra_ver_is_clobber_call(fn, ins, target, inline_math_mask)) {
                for (uint32_t r = 0u; r < 32u; r++) {
                    uint32_t v = gp_owner[r];
                    if (v == ZEUS_IR_NONE || v == cur) { continue; }
                    if ((gp_callee_mask & (1u << r)) == 0u) {
                        ok = ra_ver_err(diags, fn,
                                        "bb%u call v%u clobbers caller-saved GP reg %u holding live v%u",
                                        b, cur, r, v);
                        goto done;
                    }
                }
                for (uint32_t r = 0u; r < 32u; r++) {
                    uint32_t v = fp_owner[r];
                    if (v == ZEUS_IR_NONE || v == cur) { continue; }
                    if ((fp_callee_mask & (1u << r)) == 0u) {
                        ok = ra_ver_err(diags, fn,
                                        "bb%u call v%u clobbers caller-saved FP reg %u holding live v%u",
                                        b, cur, r, v);
                        goto done;
                    }
                }
            }

            /* 4b. Definition interference check for cur against live \ {cur} */
            uint32_t dvid = val_to_v[cur];
            if (dvid != ZEUS_IR_NONE) {
                uint32_t owner = ZEUS_IR_NONE;
                bool is_slot = false;
                if (ra->reg[cur] >= 0) {
                    owner = ra->is_fp[cur] ? fp_owner[(uint32_t)ra->reg[cur]]
                                           : gp_owner[(uint32_t)ra->reg[cur]];
                } else if (ra->spill_slot[cur] != UINT32_MAX) {
                    owner = slot_owner[ra->spill_slot[cur]];
                    is_slot = true;
                }
                if (owner != ZEUS_IR_NONE && owner != cur) {
                    bool copy_same = (ins->op == IR_COPY && ins->a < ninst && alias[ins->a] == owner);
                    if (!copy_same) {
                        if (is_slot) {
                            ok = ra_ver_err(diags, fn,
                                            "bb%u def v%u clobbers live v%u sharing spill slot %u",
                                            b, cur, owner, ra->spill_slot[cur]);
                        } else {
                            ok = ra_ver_err(diags, fn,
                                            "bb%u def v%u clobbers live v%u sharing %s reg %d",
                                            b, cur, owner, ra->is_fp[cur] ? "FP" : "GP",
                                            (int)ra->reg[cur]);
                        }
                        goto done;
                    }
                }
                /* Remove cur from live */
                live[dvid >> 6] &= ~(UINT64_C(1) << (dvid & 63u));
                if (ra->reg[cur] >= 0) {
                    uint32_t *tab = ra->is_fp[cur] ? fp_owner : gp_owner;
                    if (tab[(uint32_t)ra->reg[cur]] == cur) {
                        tab[(uint32_t)ra->reg[cur]] = ZEUS_IR_NONE;
                    }
                } else if (ra->spill_slot[cur] != UINT32_MAX &&
                           slot_owner[ra->spill_slot[cur]] == cur) {
                    slot_owner[ra->spill_slot[cur]] = ZEUS_IR_NONE;
                }
            }

            /* 4c. Add operands read by cur into live */
            if (ins->op == IR_CALL) {
                if (ins->sym.ptr == NULL &&
                    !ra_ver_add_live_val(fn, ra, ninst, alias, val_to_v, live,
                                         gp_owner, fp_owner, slot_owner, ins->a, b,
                                         "call-callee", diags)) {
                    ok = false; goto done;
                }
                if (ins->call_ret_ptr != ZEUS_IR_NONE &&
                    !ra_ver_add_live_val(fn, ra, ninst, alias, val_to_v, live,
                                         gp_owner, fp_owner, slot_owner, ins->call_ret_ptr, b,
                                         "call-sret", diags)) {
                    ok = false; goto done;
                }
                for (uint32_t k = 0u; k < ins->arg_count; k++) {
                    if (!ra_ver_add_live_val(fn, ra, ninst, alias, val_to_v, live,
                                             gp_owner, fp_owner, slot_owner,
                                             fn->arg_pool[ins->arg_start + k], b,
                                             "call-arg", diags)) {
                        ok = false; goto done;
                    }
                }
            } else if (ins->op == IR_BR || ins->op == IR_SWITCH ||
                       ins->op == IR_INDIRECT_BR || ins->op == IR_RET) {
                if (!ra_ver_add_live_val(fn, ra, ninst, alias, val_to_v, live,
                                         gp_owner, fp_owner, slot_owner, ins->a, b,
                                         "term-use", diags)) {
                    ok = false; goto done;
                }
            } else if (ins->op != IR_JMP && ins->op != IR_ALLOCA && ins->op != IR_ARG &&
                       ins->op != IR_SRET_PTR && ins->op != IR_CONST_I &&
                       ins->op != IR_CONST_F && ins->op != IR_SYM_ADDR &&
                       ins->op != IR_GLOBAL_ADDR && ins->op != IR_TLS_ADDR &&
                       ins->op != IR_BLOCK_ADDR) {
                if (!ra_ver_add_live_val(fn, ra, ninst, alias, val_to_v, live,
                                         gp_owner, fp_owner, slot_owner, ins->a, b, "use-a", diags) ||
                    !ra_ver_add_live_val(fn, ra, ninst, alias, val_to_v, live,
                                         gp_owner, fp_owner, slot_owner, ins->b, b, "use-b", diags) ||
                    !ra_ver_add_live_val(fn, ra, ninst, alias, val_to_v, live,
                                         gp_owner, fp_owner, slot_owner, ins->c, b, "use-c", diags)) {
                    ok = false; goto done;
                }
            }
        }

        /* 4d. Check all block-entry PHIs simultaneously against live-through values and each other */
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            if (fn->insts[cur].op != IR_PHI) { break; }
            if (alias[cur] != cur) { continue; }
            if (!ra_ver_add_live_val(fn, ra, ninst, alias, val_to_v, live,
                                     gp_owner, fp_owner, slot_owner, cur, b,
                                     "phi-entry", diags)) {
                ok = false; goto done;
            }
        }
    }

done:
    zeus_arena_free(&ver_ar);
    return ok;
}

void zeus_regalloc_free(ZeusRegAlloc *ra) {
    if (ra == NULL) { return; }
    if (ra->owns_mem) {
        free(ra->reg);
        free(ra->is_fp);
        free(ra->spill_slot);
    }
    ra->reg = NULL;
    ra->is_fp = NULL;
    ra->spill_slot = NULL;
    ra->spill_slot_count = 0u;
    ra->inst_count = 0u;
    ra->callee_gp_mask = 0u;
    ra->callee_fp_mask = 0u;
    ra->owns_mem = false;
}
