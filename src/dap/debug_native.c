#include "dap/debug_native.h"

#include "core/buf.h"
#include "dap/dbg_dwarf.h"
#include "dap/dbg_target.h"

#include <ctype.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * Native CLI Debugger State
 * ========================================================================= */

typedef struct NatBp {
    uint32_t id;
    uint64_t addr; /* runtime slid address */
    char desc[160];
    char cond[256];
    uint32_t hits;
    bool enabled;
} NatBp;

typedef struct NatWp {
    uint32_t id;
    uint64_t addr;
    size_t size;
    char expr[128];
    bool enabled;
} NatWp;

typedef struct NatSrcCache {
    char *path;
    char **lines;
    size_t count;
} NatSrcCache;

typedef struct NatDbg {
    NatSession ses;

    NatBp bps[128];
    size_t bp_count;
    uint32_t next_bp_id;

    NatWp wps[16];
    size_t wp_count;
    uint32_t next_wp_id;

    size_t sel_frame;

    NatSrcCache src_cache[16];
    size_t src_cache_count;

    const char *const *ex_cmds;
    size_t ex_count;
    size_t ex_idx;
    char last_cmd[32];
} NatDbg;

/* =========================================================================
 * Binary Magic Detection
 * ========================================================================= */

bool zeus_debug_is_native_binary(const char *path) {
    if (path == NULL || path[0] == '\0') { return false; }
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) { return false; }
    uint8_t magic[4] = {0, 0, 0, 0};
    size_t n = fread(magic, 1u, 4u, fp);
    fclose(fp);
    if (n < 4u) { return false; }
    /* ELF */
    if (magic[0] == 0x7fu && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F') {
        return true;
    }
    /* Mach-O 64 LE / BE / Universal Fat */
    uint32_t m = (uint32_t)magic[0] | ((uint32_t)magic[1] << 8) |
                 ((uint32_t)magic[2] << 16) | ((uint32_t)magic[3] << 24);
    if (m == 0xfeedfacfu || m == 0xcffaedfeu || m == 0xbebafecau || m == 0xcafebabeu) {
        return true;
    }
    /* PE / MZ */
    if (magic[0] == 'M' && magic[1] == 'Z') { return true; }
    return false;
}

/* =========================================================================
 * Small Utility Helpers
 * ========================================================================= */

static const char *nat_basename(const char *p) {
    if (p == NULL) { return "<unknown>"; }
    const char *s1 = strrchr(p, '/');
    const char *s2 = strrchr(p, '\\');
    const char *s = s1;
    if (s2 != NULL && (s == NULL || s2 > s)) { s = s2; }
    return s != NULL ? s + 1 : p;
}

static char *nat_strdup(const char *s) {
    if (s == NULL) { return NULL; }
    size_t n = strlen(s);
    char *p = (char *)malloc(n + 1u);
    if (p != NULL) { memcpy(p, s, n + 1u); }
    return p;
}

static uint64_t nat_to_runtime(const NatSession *s, uint64_t link_addr) {
    return link_addr + s->slide;
}

static uint64_t nat_to_link(const NatSession *s, uint64_t rt_addr) {
    return rt_addr - s->slide;
}

static uint64_t nat_strip_pac(DbgArch arch, uint64_t addr) {
    if (arch == DBG_ARCH_ARM64) {
#if defined(__APPLE__)
        return addr & 0x00007fffffffffffULL;
#else
        return addr & 0x0000ffffffffffffULL;
#endif
    }
    return addr;
}

static uint64_t bytes_to_u64(const uint8_t *b, size_t sz) {
    uint64_t v = 0u;
    if (sz > 8u) { sz = 8u; }
    for (size_t i = 0u; i < sz; i++) { v |= ((uint64_t)b[i]) << (unsigned)(i * 8u); }
    return v;
}

static int64_t sign_extend_u64(uint64_t v, size_t sz) {
    if (sz == 1u) { return (int64_t)(int8_t)v; }
    if (sz == 2u) { return (int64_t)(int16_t)v; }
    if (sz == 4u) { return (int64_t)(int32_t)v; }
    return (int64_t)v;
}

/* =========================================================================
 * Address Slide & Full .eh_frame CFI Stack Unwinding (with FP-Chain Fallback)
 * ========================================================================= */

static void nat_fill_frame_info(const NatSession *s, NatFrame *fr) {
    fr->link_pc = nat_to_link(s, fr->pc);
    fr->dfunc = dbg_dwarf_find_func_by_addr(&s->dw, fr->link_pc);
    if (fr->dfunc != NULL && fr->dfunc->name != NULL) {
        fr->sym_name = fr->dfunc->name;
        fr->sym_off = fr->link_pc - fr->dfunc->low_pc;
    } else {
        const DbgSym *sym = dbg_dwarf_find_sym_by_addr(&s->dw, fr->link_pc, &fr->sym_off);
        if (sym != NULL) { fr->sym_name = sym->name; }
    }
    (void)dbg_dwarf_addr_to_line(&s->dw, fr->link_pc, &fr->src_file, &fr->src_line);
}

static bool nat_read_frame_reg(const NatSession *s, DbgArch arch, size_t depth,
                               uint64_t cur_sp, uint64_t cur_fp, uint64_t cur_lr,
                               uint32_t reg_num, uint64_t *out_val) {
    if ((arch == DBG_ARCH_ARM64 && reg_num == 31u) ||
        (arch == DBG_ARCH_X86_64 && reg_num == 7u) ||
        (arch == DBG_ARCH_RISCV64 && reg_num == 2u)) {
        *out_val = cur_sp;
        return true;
    }
    if ((arch == DBG_ARCH_ARM64 && reg_num == 29u) ||
        (arch == DBG_ARCH_X86_64 && reg_num == 6u) ||
        (arch == DBG_ARCH_RISCV64 && reg_num == 8u)) {
        *out_val = cur_fp;
        return true;
    }
    if ((arch == DBG_ARCH_ARM64 && reg_num == 30u) ||
        (arch == DBG_ARCH_RISCV64 && reg_num == 1u)) {
        *out_val = cur_lr;
        return cur_lr != 0u || depth == 0u;
    }
    if (depth == 0u && reg_num < 32u) {
        *out_val = s->regs.gpr[reg_num];
        return true;
    }
    return false;
}

static bool nat_apply_cfa_rule(const NatSession *s, DbgArch arch, size_t depth,
                               uint64_t cfa, uint64_t cur_sp, uint64_t cur_fp, uint64_t cur_lr,
                               const DbgCfaRegRule *rule, uint64_t default_val,
                               bool *out_defined, uint64_t *out_val) {
    *out_defined = true;
    switch (rule->kind) {
    case DBG_CFA_RULE_OFFSET: {
        uint64_t addr = (uint64_t)((int64_t)cfa + rule->offset);
        uint64_t v = 0u;
        if (!dbg_target_read_mem(s->target, addr, &v, 8u)) { return false; }
        *out_val = v;
        return true;
    }
    case DBG_CFA_RULE_VAL_OFFSET:
        *out_val = (uint64_t)((int64_t)cfa + rule->offset);
        return true;
    case DBG_CFA_RULE_REGISTER:
        return nat_read_frame_reg(s, arch, depth, cur_sp, cur_fp, cur_lr,
                                  rule->reg_num, out_val);
    case DBG_CFA_RULE_SAME_VALUE:
        *out_val = default_val;
        return true;
    case DBG_CFA_RULE_UNDEF:
    default:
        *out_defined = false;
        *out_val = default_val;
        return true;
    }
}

void nat_session_unwind(NatSession *s) {
    s->frame_count = 0u;
    if (!dbg_target_read_regs(s->target, &s->regs)) { return; }

    DbgArch arch = dbg_target_arch(s->target);
    NatFrame *f0 = &s->frames[s->frame_count++];
    memset(f0, 0, sizeof(*f0));
    f0->pc = nat_strip_pac(arch, s->regs.pc);
    f0->fp = nat_strip_pac(arch, s->regs.fp);
    f0->sp = nat_strip_pac(arch, s->regs.sp);
    f0->lr = nat_strip_pac(arch, s->regs.lr);
    nat_fill_frame_info(s, f0);

    uint64_t cur_pc = f0->pc;
    uint64_t cur_sp = f0->sp;
    uint64_t cur_fp = f0->fp;
    uint64_t cur_lr = f0->lr;
    bool leaf_lr_checked = false;

    for (size_t depth = 0u; depth < 32u && s->frame_count < 32u; depth++) {
        uint64_t link_pc = nat_to_link(s, cur_pc);
        const DbgCfaRow *row = s->has_dw ? dbg_dwarf_lookup_cfa_row(&s->dw, link_pc) : NULL;

        if (row != NULL) {
            uint64_t cfa_base = 0u;
            if (nat_read_frame_reg(s, arch, depth, cur_sp, cur_fp, cur_lr,
                                   row->cfa_reg, &cfa_base)) {
                uint64_t cfa = (uint64_t)((int64_t)cfa_base + row->cfa_off);
                s->frames[s->frame_count - 1u].cfa = cfa;

                uint64_t ret_addr = 0u;
                bool ra_def = false;
                bool ra_ok = nat_apply_cfa_rule(s, arch, depth, cfa, cur_sp, cur_fp, cur_lr,
                                                &row->ra_rule, cur_lr, &ra_def, &ret_addr);
                if (!ra_def) {
                    /* Frameless leaf function on ARM64 / RV64: RA is still in LR on frame #0 */
                    if (depth == 0u && (arch == DBG_ARCH_ARM64 || arch == DBG_ARCH_RISCV64) &&
                        cur_lr != 0u) {
                        ret_addr = cur_lr;
                        ra_ok = true;
                    } else {
                        ra_ok = false;
                    }
                }
                if (ra_ok) {
                    ret_addr = nat_strip_pac(arch, ret_addr);
                }
                if (ra_ok && ret_addr != 0u) {
                    uint64_t prev_fp = cur_fp;
                    bool fp_def = false;
                    (void)nat_apply_cfa_rule(s, arch, depth, cfa, cur_sp, cur_fp, cur_lr,
                                             &row->fp_rule, cur_fp, &fp_def, &prev_fp);
                    prev_fp = nat_strip_pac(arch, prev_fp);

                    uint64_t prev_sp = cfa;
                    bool sp_def = false;
                    if (row->sp_rule.kind != DBG_CFA_RULE_UNDEF &&
                        row->sp_rule.kind != DBG_CFA_RULE_SAME_VALUE) {
                        (void)nat_apply_cfa_rule(s, arch, depth, cfa, cur_sp, cur_fp, cur_lr,
                                                 &row->sp_rule, cfa, &sp_def, &prev_sp);
                    }
                    prev_sp = nat_strip_pac(arch, prev_sp);

                    uint64_t call_pc = (ret_addr > 0u) ? (ret_addr - 1u) : ret_addr;
                    /* Guard against degenerate non-progress loops */
                    if (prev_sp == cur_sp && call_pc == cur_pc) { break; }
                    if (prev_sp != 0u && cur_sp != 0u && prev_sp < cur_sp) { break; }

                    NatFrame *nf = &s->frames[s->frame_count++];
                    memset(nf, 0, sizeof(*nf));
                    nf->pc = call_pc;
                    nf->ret_addr = ret_addr;
                    nf->fp = prev_fp;
                    nf->sp = prev_sp;
                    nf->lr = 0u;
                    nat_fill_frame_info(s, nf);

                    cur_pc = call_pc;
                    cur_sp = prev_sp;
                    cur_fp = prev_fp;
                    cur_lr = 0u;
                    leaf_lr_checked = true;
                    continue;
                }
            }
        }

        /* Fallback path when no .eh_frame FDE covers current PC (e.g. libc/dyld/unannotated):
         * 1) On frame #0 for ARM64/RV64, detect frameless leaf via LR != saved_lr. */
        if (!leaf_lr_checked && depth == 0u &&
            (arch == DBG_ARCH_ARM64 || arch == DBG_ARCH_RISCV64) && cur_lr != 0u) {
            leaf_lr_checked = true;
            uint64_t saved_lr = 0u;
            if (cur_fp != 0u && (cur_fp & 7u) == 0u) {
                uint64_t lr_addr = (arch == DBG_ARCH_RISCV64) ? (cur_fp - 8u) : (cur_fp + 8u);
                if (dbg_target_read_mem(s->target, lr_addr, &saved_lr, 8u)) {
                    saved_lr = nat_strip_pac(arch, saved_lr);
                }
            }
            uint64_t link_lr = nat_to_link(s, cur_lr);
            const NatFrame *top = &s->frames[0];
            bool lr_in_cur_fn = (top->dfunc != NULL && link_lr >= top->dfunc->low_pc &&
                                 top->dfunc->high_pc > top->dfunc->low_pc &&
                                 link_lr < top->dfunc->high_pc);
            if (!lr_in_cur_fn && cur_lr != saved_lr) {
                uint64_t call_pc = cur_lr > 0u ? (cur_lr - 1u) : cur_lr;
                NatFrame *f1 = &s->frames[s->frame_count++];
                memset(f1, 0, sizeof(*f1));
                f1->pc = call_pc;
                f1->ret_addr = cur_lr;
                f1->fp = cur_fp;
                f1->sp = cur_sp;
                nat_fill_frame_info(s, f1);
                cur_pc = call_pc;
                cur_lr = 0u;
                continue;
            }
        }

        /* 2) Classic FP-chain fallback: [fp]=prev_fp, [fp+8]=ret_addr (RV64: [fp-16], [fp-8]) */
        if (cur_fp == 0u || (cur_fp & 7u) != 0u) { break; }
        uint64_t pair[2] = {0u, 0u};
        uint64_t prev_fp = 0u, ret_addr = 0u;
        if (arch == DBG_ARCH_RISCV64) {
            if (cur_fp < 16u || !dbg_target_read_mem(s->target, cur_fp - 16u, pair, 16u)) { break; }
            prev_fp = pair[0];
            ret_addr = pair[1];
        } else {
            if (!dbg_target_read_mem(s->target, cur_fp, pair, 16u)) { break; }
            prev_fp = pair[0];
            ret_addr = pair[1];
        }
        if (ret_addr == 0u) { break; }
        prev_fp = nat_strip_pac(arch, prev_fp);
        ret_addr = nat_strip_pac(arch, ret_addr);
        uint64_t call_pc = (ret_addr > 0u) ? (ret_addr - 1u) : ret_addr;

        NatFrame *fr = &s->frames[s->frame_count++];
        memset(fr, 0, sizeof(*fr));
        fr->pc = call_pc;
        fr->ret_addr = ret_addr;
        fr->fp = prev_fp;
        fr->sp = cur_fp + 16u;
        nat_fill_frame_info(s, fr);

        if (prev_fp <= cur_fp || prev_fp - cur_fp > 0x1000000u) { break; }
        cur_pc = call_pc;
        cur_sp = cur_fp + 16u;
        cur_fp = prev_fp;
        cur_lr = 0u;
    }
}

uint64_t nat_session_caller_ret_addr(const NatSession *s) {
    if (s->frame_count >= 2u) {
        if (s->frames[1].ret_addr != 0u) { return s->frames[1].ret_addr; }
        return s->frames[1].pc + 1u;
    }
    DbgArch arch = dbg_target_arch(s->target);
    if (arch == DBG_ARCH_ARM64 || arch == DBG_ARCH_RISCV64) {
        return nat_strip_pac(arch, s->regs.lr);
    }
    if (arch == DBG_ARCH_X86_64) {
        uint64_t ra = 0u;
        if (s->regs.fp != 0u && dbg_target_read_mem(s->target, s->regs.fp + 8u, &ra, 8u)) {
            return ra;
        }
        if (s->regs.sp != 0u && dbg_target_read_mem(s->target, s->regs.sp, &ra, 8u)) {
            return ra;
        }
    }
    return 0u;
}

uint64_t nat_session_resolve_func_entry(const NatSession *s, const char *name) {
    const DbgFunc *fn = dbg_dwarf_find_func_by_name(&s->dw, name);
    if (fn != NULL && fn->low_pc != 0u) {
        uint64_t best = fn->low_pc;
        uint64_t hi = fn->high_pc > fn->low_pc ? fn->high_pc : fn->low_pc + 0x400u;
        for (size_t i = 0u; i < s->dw.line_count; i++) {
            const DbgLineEntry *le = &s->dw.lines[i];
            if (!le->end_seq && le->addr > fn->low_pc && le->addr < hi && le->line > 0u) {
                best = le->addr;
                break;
            }
        }
        return nat_to_runtime(s, best);
    }
    const DbgSym *sym = dbg_dwarf_find_sym_by_name(&s->dw, name);
    if (sym != NULL) { return nat_to_runtime(s, sym->addr); }
    return 0u;
}

/* =========================================================================
 * DWARF Variable Location & Type/Value Formatting
 * ========================================================================= */

static uint64_t nat_eval_frame_base(const NatSession *s, size_t frame_idx) {
    if (frame_idx >= s->frame_count) { return 0u; }
    const NatFrame *fr = &s->frames[frame_idx];
    if (fr->dfunc != NULL && fr->dfunc->has_frame_base) {
        if (fr->dfunc->fb_kind == DBG_LOC_CFA) {
            if (fr->cfa != 0u) { return fr->cfa; }
            uint32_t cfa_reg = 0u;
            int64_t cfa_off = 0;
            if (dbg_dwarf_lookup_cfa(&s->dw, fr->link_pc, &cfa_reg, &cfa_off)) {
                DbgArch arch = dbg_target_arch(s->target);
                uint64_t base = fr->fp;
                if ((arch == DBG_ARCH_ARM64 && cfa_reg == 31u) ||
                    (arch == DBG_ARCH_X86_64 && cfa_reg == 7u) ||
                    (arch == DBG_ARCH_RISCV64 && cfa_reg == 2u)) {
                    base = fr->sp;
                } else if ((arch == DBG_ARCH_ARM64 && cfa_reg == 29u) ||
                           (arch == DBG_ARCH_X86_64 && cfa_reg == 6u) ||
                           (arch == DBG_ARCH_RISCV64 && cfa_reg == 8u)) {
                    base = fr->fp;
                } else if (frame_idx == 0u && cfa_reg < 32u) {
                    base = s->regs.gpr[cfa_reg];
                }
                return (uint64_t)((int64_t)base + cfa_off);
            }
            return fr->fp != 0u ? fr->fp : fr->sp;
        }
        if (fr->dfunc->fb_kind == DBG_LOC_REG || fr->dfunc->fb_kind == DBG_LOC_BREG) {
            uint32_t r = fr->dfunc->fb_reg;
            uint64_t base = 0u;
            DbgArch arch = dbg_target_arch(s->target);
            if ((arch == DBG_ARCH_ARM64 && r == 29u) ||
                (arch == DBG_ARCH_X86_64 && r == 6u) ||
                (arch == DBG_ARCH_RISCV64 && r == 8u)) {
                base = fr->fp;
            } else if ((arch == DBG_ARCH_ARM64 && r == 31u) ||
                       (arch == DBG_ARCH_X86_64 && r == 7u) ||
                       (arch == DBG_ARCH_RISCV64 && r == 2u)) {
                base = fr->sp;
            } else if (frame_idx == 0u && r < 32u) {
                base = s->regs.gpr[r];
            } else {
                base = fr->fp;
            }
            return (uint64_t)((int64_t)base + fr->dfunc->fb_off);
        }
    }
    return fr->fp;
}

bool nat_session_resolve_var(const NatSession *s, size_t frame_idx, const DbgVar *var,
                             uint64_t *out_addr, uint64_t *out_val, bool *out_in_reg) {
    *out_addr = 0u;
    *out_val = 0u;
    *out_in_reg = false;
    if (var == NULL) { return false; }

    switch (var->loc_kind) {
    case DBG_LOC_FBREG: {
        uint64_t fb = nat_eval_frame_base(s, frame_idx);
        if (fb == 0u) { return false; }
        *out_addr = (uint64_t)((int64_t)fb + var->loc_val);
        return true;
    }
    case DBG_LOC_BREG: {
        if (frame_idx >= s->frame_count) { return false; }
        const NatFrame *fr = &s->frames[frame_idx];
        uint64_t base = 0u;
        DbgArch arch = dbg_target_arch(s->target);
        if ((arch == DBG_ARCH_ARM64 && var->reg_num == 29u) ||
            (arch == DBG_ARCH_X86_64 && var->reg_num == 6u) ||
            (arch == DBG_ARCH_RISCV64 && var->reg_num == 8u)) {
            base = fr->fp;
        } else if ((arch == DBG_ARCH_ARM64 && var->reg_num == 31u) ||
                   (arch == DBG_ARCH_X86_64 && var->reg_num == 7u) ||
                   (arch == DBG_ARCH_RISCV64 && var->reg_num == 2u)) {
            base = fr->sp;
        } else if (frame_idx == 0u && var->reg_num < 32u) {
            base = s->regs.gpr[var->reg_num];
        } else {
            return false;
        }
        *out_addr = (uint64_t)((int64_t)base + var->loc_val);
        return true;
    }
    case DBG_LOC_REG:
        if (frame_idx == 0u && var->reg_num < 32u) {
            *out_in_reg = true;
            *out_val = s->regs.gpr[var->reg_num];
            return true;
        }
        return false;
    case DBG_LOC_ADDR:
        *out_addr = nat_to_runtime(s, (uint64_t)var->loc_val);
        return true;
    case DBG_LOC_CONST:
        *out_in_reg = true;
        *out_val = (uint64_t)var->loc_val;
        return true;
    default:
        return false;
    }
}

const DbgType *nat_unwrap_type(const DbgDwarf *dw, uint64_t die_off) {
    for (int depth = 0; depth < 16 && die_off != 0u; depth++) {
        const DbgType *t = dbg_dwarf_find_type(dw, die_off);
        if (t == NULL) { return NULL; }
        if (t->kind == DBG_TY_TYPEDEF && t->ref_type_off != 0u) {
            die_off = t->ref_type_off;
            continue;
        }
        return t;
    }
    return NULL;
}

uint32_t nat_type_size(const DbgDwarf *dw, const DbgType *t) {
    if (t == NULL) { return 8u; }
    if (t->byte_size != 0u) { return t->byte_size; }
    if (t->kind == DBG_TY_PTR) { return 8u; }
    if (t->kind == DBG_TY_ARRAY) {
        const DbgType *et = nat_unwrap_type(dw, t->ref_type_off);
        return nat_type_size(dw, et) * (uint32_t)(t->array_len > 0u ? t->array_len : 1u);
    }
    return 8u;
}

void nat_type_label(const DbgDwarf *dw, uint64_t die_off, char *buf, size_t cap) {
    const DbgType *t = dbg_dwarf_find_type(dw, die_off);
    if (t == NULL) { (void)snprintf(buf, cap, "int"); return; }
    if (t->kind == DBG_TY_TYPEDEF) {
        if (t->name != NULL) { (void)snprintf(buf, cap, "%s", t->name); return; }
        nat_type_label(dw, t->ref_type_off, buf, cap);
        return;
    }
    switch (t->kind) {
    case DBG_TY_PTR: {
        char inner[64];
        if (t->ref_type_off == 0u) { (void)snprintf(buf, cap, "void *"); }
        else {
            nat_type_label(dw, t->ref_type_off, inner, sizeof(inner));
            (void)snprintf(buf, cap, "%s *", inner);
        }
        break;
    }
    case DBG_TY_ARRAY: {
        char inner[64];
        nat_type_label(dw, t->ref_type_off, inner, sizeof(inner));
        (void)snprintf(buf, cap, "%s[%llu]", inner, (unsigned long long)t->array_len);
        break;
    }
    case DBG_TY_STRUCT:
        (void)snprintf(buf, cap, "struct %s", t->name != NULL ? t->name : "<anon>");
        break;
    case DBG_TY_UNION:
        (void)snprintf(buf, cap, "union %s", t->name != NULL ? t->name : "<anon>");
        break;
    case DBG_TY_ENUM:
        (void)snprintf(buf, cap, "enum %s", t->name != NULL ? t->name : "<anon>");
        break;
    default:
        (void)snprintf(buf, cap, "%s", t->name != NULL ? t->name : "int");
        break;
    }
}

void nat_format_value(const NatSession *s, const DbgType *t, uint64_t addr,
                      bool in_reg, uint64_t reg_val, int depth, ZeusBuf *out) {
    char tmp[160];
    if (depth > 4) { (void)zeus_buf_push_str(out, "..."); return; }
    if (t == NULL) {
        uint64_t v = reg_val;
        if (!in_reg) { (void)dbg_target_read_mem(s->target, addr, &v, 8u); }
        (void)snprintf(tmp, sizeof(tmp), "0x%" PRIx64 " (%" PRId64 ")", v, (int64_t)v);
        (void)zeus_buf_push_str(out, tmp);
        return;
    }
    if (t->kind == DBG_TY_TYPEDEF && t->ref_type_off != 0u) {
        nat_format_value(s, nat_unwrap_type(&s->dw, t->ref_type_off), addr, in_reg, reg_val, depth + 1, out);
        return;
    }

    uint32_t sz = nat_type_size(&s->dw, t);
    if (t->kind == DBG_TY_STRUCT || t->kind == DBG_TY_UNION) {
        if (in_reg) {
            (void)snprintf(tmp, sizeof(tmp), "0x%" PRIx64, reg_val);
            (void)zeus_buf_push_str(out, tmp);
            return;
        }
        (void)zeus_buf_push_str(out, "{ ");
        for (size_t i = 0u; i < t->member_count && i < 16u; i++) {
            if (i > 0u) { (void)zeus_buf_push_str(out, ", "); }
            const DbgMember *m = &t->members[i];
            (void)snprintf(tmp, sizeof(tmp), ".%s = ", m->name != NULL ? m->name : "?");
            (void)zeus_buf_push_str(out, tmp);
            const DbgType *mt = nat_unwrap_type(&s->dw, m->type_off);
            nat_format_value(s, mt, addr + (uint64_t)m->offset, false, 0u, depth + 1, out);
        }
        (void)zeus_buf_push_str(out, " }");
        return;
    }
    if (t->kind == DBG_TY_ARRAY) {
        if (in_reg) {
            (void)snprintf(tmp, sizeof(tmp), "0x%" PRIx64, reg_val);
            (void)zeus_buf_push_str(out, tmp);
            return;
        }
        const DbgType *et = nat_unwrap_type(&s->dw, t->ref_type_off);
        uint32_t esz = nat_type_size(&s->dw, et);
        if (et != NULL && et->kind == DBG_TY_CHAR && esz == 1u) {
            char sbuf[65];
            size_t take = t->array_len < 64u ? (size_t)t->array_len : 64u;
            memset(sbuf, 0, sizeof(sbuf));
            if (dbg_target_read_mem(s->target, addr, sbuf, take)) {
                (void)zeus_buf_push_u8(out, '"');
                (void)zeus_buf_push_str(out, sbuf);
                (void)zeus_buf_push_u8(out, '"');
                return;
            }
        }
        (void)zeus_buf_push_u8(out, '[');
        uint64_t n = t->array_len < 16u ? t->array_len : 16u;
        for (uint64_t i = 0u; i < n; i++) {
            if (i > 0u) { (void)zeus_buf_push_str(out, ", "); }
            nat_format_value(s, et, addr + i * (uint64_t)esz, false, 0u, depth + 1, out);
        }
        if (t->array_len > 16u) { (void)zeus_buf_push_str(out, ", ..."); }
        (void)zeus_buf_push_u8(out, ']');
        return;
    }

    uint8_t raw[8];
    memset(raw, 0, sizeof(raw));
    size_t rsz = (sz > 0u && sz <= 8u) ? (size_t)sz : 8u;
    if (in_reg) {
        for (size_t i = 0u; i < rsz; i++) { raw[i] = (uint8_t)((reg_val >> (unsigned)(i * 8u)) & 0xffu); }
    } else if (!dbg_target_read_mem(s->target, addr, raw, rsz)) {
        (void)snprintf(tmp, sizeof(tmp), "<unreadable 0x%" PRIx64 ">", addr);
        (void)zeus_buf_push_str(out, tmp);
        return;
    }
    uint64_t uval = bytes_to_u64(raw, rsz);

    switch (t->kind) {
    case DBG_TY_BOOL:
        (void)zeus_buf_push_str(out, uval != 0u ? "true" : "false");
        break;
    case DBG_TY_CHAR: {
        int8_t ch = (int8_t)uval;
        if (ch >= 32 && ch < 127) { (void)snprintf(tmp, sizeof(tmp), "%d '%c'", (int)ch, (char)ch); }
        else { (void)snprintf(tmp, sizeof(tmp), "%d", (int)ch); }
        (void)zeus_buf_push_str(out, tmp);
        break;
    }
    case DBG_TY_INT:
    case DBG_TY_ENUM:
        (void)snprintf(tmp, sizeof(tmp), "%" PRId64, sign_extend_u64(uval, rsz));
        (void)zeus_buf_push_str(out, tmp);
        break;
    case DBG_TY_UINT:
        (void)snprintf(tmp, sizeof(tmp), "%" PRIu64, uval);
        (void)zeus_buf_push_str(out, tmp);
        break;
    case DBG_TY_FLOAT:
        if (rsz == 4u) {
            float fv = 0.0f;
            memcpy(&fv, raw, 4u);
            (void)snprintf(tmp, sizeof(tmp), "%g", (double)fv);
        } else {
            double dv = 0.0;
            memcpy(&dv, raw, 8u);
            (void)snprintf(tmp, sizeof(tmp), "%g", dv);
        }
        (void)zeus_buf_push_str(out, tmp);
        break;
    case DBG_TY_PTR: {
        (void)snprintf(tmp, sizeof(tmp), "0x%" PRIx64, uval);
        (void)zeus_buf_push_str(out, tmp);
        const DbgType *pt = nat_unwrap_type(&s->dw, t->ref_type_off);
        if (uval != 0u && pt != NULL && pt->kind == DBG_TY_CHAR && nat_type_size(&s->dw, pt) == 1u) {
            char sbuf[65];
            memset(sbuf, 0, sizeof(sbuf));
            if (dbg_target_read_mem(s->target, uval, sbuf, 64u)) {
                (void)zeus_buf_push_str(out, " -> \"");
                (void)zeus_buf_push_str(out, sbuf);
                (void)zeus_buf_push_u8(out, '"');
            }
        }
        break;
    }
    default:
        (void)snprintf(tmp, sizeof(tmp), "0x%" PRIx64, uval);
        (void)zeus_buf_push_str(out, tmp);
        break;
    }
}

void nat_format_natval(const NatSession *s, const NatVal *v, ZeusBuf *out,
                       char *type_buf, size_t type_cap) {
    if (v->is_lvalue && v->type != NULL) {
        if (type_buf != NULL && type_cap > 0u) {
            nat_type_label(&s->dw, v->type->die_off, type_buf, type_cap);
        }
        nat_format_value(s, v->type, v->addr, v->in_reg, v->raw_u64, 0, out);
        return;
    }
    if (type_buf != NULL && type_cap > 0u) {
        if (v->type != NULL) {
            nat_type_label(&s->dw, v->type->die_off, type_buf, type_cap);
        } else if (v->type_name[0] != '\0') {
            (void)snprintf(type_buf, type_cap, "%s", v->type_name);
        } else if (v->is_float) {
            (void)snprintf(type_buf, type_cap, "double");
        } else if (v->is_ptr) {
            (void)snprintf(type_buf, type_cap, "void *");
        } else if (v->is_unsigned) {
            (void)snprintf(type_buf, type_cap, "uint64_t");
        } else {
            (void)snprintf(type_buf, type_cap, "int64_t");
        }
    }
    char tmp[128];
    if (v->is_float) {
        (void)snprintf(tmp, sizeof(tmp), "%g", v->fval);
        (void)zeus_buf_push_str(out, tmp);
    } else if (v->is_ptr) {
        (void)snprintf(tmp, sizeof(tmp), "0x%" PRIx64, v->raw_u64);
        (void)zeus_buf_push_str(out, tmp);
        if (v->type != NULL && v->type->kind == DBG_TY_PTR && v->raw_u64 != 0u) {
            const DbgType *pt = nat_unwrap_type(&s->dw, v->type->ref_type_off);
            if (pt != NULL && pt->kind == DBG_TY_CHAR && nat_type_size(&s->dw, pt) == 1u) {
                char sbuf[65];
                memset(sbuf, 0, sizeof(sbuf));
                if (dbg_target_read_mem(s->target, v->raw_u64, sbuf, 64u)) {
                    (void)zeus_buf_push_str(out, " -> \"");
                    (void)zeus_buf_push_str(out, sbuf);
                    (void)zeus_buf_push_u8(out, '"');
                }
            }
        }
    } else if (v->is_unsigned) {
        if (strcmp(v->type_name, "uint64_t") == 0 && v->raw_u64 > 0xffffu) {
            (void)snprintf(tmp, sizeof(tmp), "0x%" PRIx64 " (%" PRIu64 ")", v->raw_u64, v->raw_u64);
        } else {
            (void)snprintf(tmp, sizeof(tmp), "%" PRIu64, v->raw_u64);
        }
        (void)zeus_buf_push_str(out, tmp);
    } else {
        (void)snprintf(tmp, sizeof(tmp), "%" PRId64, (int64_t)v->raw_u64);
        (void)zeus_buf_push_str(out, tmp);
    }
}

/* =========================================================================
 * Full C Expression Evaluator (Recursive Descent — Zero UB, Strict ISO C11)
 * ========================================================================= */

typedef struct NatExprParser {
    const NatSession *s;
    size_t frame_idx;
    const char *p;
    bool err;
    unsigned depth;
} NatExprParser;

static void ep_skip_ws(NatExprParser *ep) {
    while (*ep->p != '\0' && isspace((unsigned char)*ep->p)) { ep->p++; }
}

static bool nat_read_named_reg(const NatSession *s, const char *name, uint64_t *out) {
    if (strcmp(name, "pc") == 0 || strcmp(name, "rip") == 0) { *out = s->regs.pc; return true; }
    if (strcmp(name, "sp") == 0 || strcmp(name, "rsp") == 0) { *out = s->regs.sp; return true; }
    if (strcmp(name, "fp") == 0 || strcmp(name, "rbp") == 0 || strcmp(name, "x29") == 0) {
        *out = s->regs.fp; return true;
    }
    if (strcmp(name, "lr") == 0 || strcmp(name, "x30") == 0 || strcmp(name, "ra") == 0) {
        *out = s->regs.lr; return true;
    }
    if (strcmp(name, "cpsr") == 0 || strcmp(name, "rflags") == 0 || strcmp(name, "eflags") == 0) {
        *out = s->regs.flags; return true;
    }
    if (name[0] == 'x' && isdigit((unsigned char)name[1])) {
        char *endp = NULL;
        unsigned long idx = strtoul(name + 1, &endp, 10);
        if (endp != NULL && *endp == '\0' && idx < 32u) { *out = s->regs.gpr[idx]; return true; }
    }
    if (name[0] == 'w' && isdigit((unsigned char)name[1])) {
        char *endp = NULL;
        unsigned long idx = strtoul(name + 1, &endp, 10);
        if (endp != NULL && *endp == '\0' && idx < 32u) {
            *out = s->regs.gpr[idx] & 0xffffffffULL;
            return true;
        }
    }
    static const char *const kX64Names[16] = {
        "rax", "rdx", "rcx", "rbx", "rsi", "rdi", "rbp", "rsp",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"
    };
    for (int i = 0; i < 16; i++) {
        if (strcmp(name, kX64Names[i]) == 0) { *out = s->regs.gpr[i]; return true; }
    }
    static const char *const kRvNames[32] = {
        "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2",
        "s0", "s1", "a0", "a1", "a2", "a3", "a4", "a5",
        "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7",
        "s8", "s9", "s10", "s11", "t3", "t4", "t5", "t6"
    };
    if (s->regs.arch == DBG_ARCH_RISCV64) {
        for (int i = 0; i < 32; i++) {
            if (strcmp(name, kRvNames[i]) == 0) { *out = s->regs.gpr[i]; return true; }
        }
    }
    return false;
}

static bool ep_to_rvalue(NatExprParser *ep, NatVal *v) {
    if (!v->is_lvalue) { return true; }
    const DbgType *t = v->type;
    if (t != NULL && t->kind == DBG_TY_TYPEDEF && t->ref_type_off != 0u) {
        t = nat_unwrap_type(&ep->s->dw, t->ref_type_off);
    }
    if (t != NULL && t->kind == DBG_TY_ARRAY) {
        /* Array decays to pointer to first element in expression context */
        v->is_lvalue = false;
        v->is_ptr = true;
        v->is_unsigned = true;
        v->raw_u64 = v->addr;
        return true;
    }
    if (t != NULL && (t->kind == DBG_TY_STRUCT || t->kind == DBG_TY_UNION)) {
        ep->err = true;
        return false;
    }
    uint32_t sz = nat_type_size(&ep->s->dw, t);
    size_t rsz = (sz > 0u && sz <= 8u) ? (size_t)sz : 8u;
    uint8_t raw[8];
    memset(raw, 0, sizeof(raw));
    if (v->in_reg) {
        for (size_t i = 0u; i < rsz; i++) {
            raw[i] = (uint8_t)((v->raw_u64 >> (unsigned)(i * 8u)) & 0xffu);
        }
    } else if (!dbg_target_read_mem(ep->s->target, v->addr, raw, rsz)) {
        ep->err = true;
        return false;
    }
    uint64_t u = bytes_to_u64(raw, rsz);
    v->is_lvalue = false;
    v->in_reg = false;
    v->is_float = false;
    v->is_unsigned = false;
    v->is_ptr = false;
    if (t == NULL) {
        v->raw_u64 = u;
        v->is_unsigned = true;
        (void)snprintf(v->type_name, sizeof(v->type_name), "uint64_t");
    } else if (t->kind == DBG_TY_FLOAT) {
        v->is_float = true;
        if (rsz == 4u) {
            float fv = 0.0f;
            memcpy(&fv, raw, 4u);
            v->fval = (double)fv;
        } else {
            double dv = 0.0;
            memcpy(&dv, raw, 8u);
            v->fval = dv;
        }
        (void)snprintf(v->type_name, sizeof(v->type_name), "double");
    } else if (t->kind == DBG_TY_PTR) {
        v->raw_u64 = u;
        v->is_ptr = true;
        v->is_unsigned = true;
    } else if (t->kind == DBG_TY_UINT || t->kind == DBG_TY_BOOL) {
        v->raw_u64 = u;
        v->is_unsigned = true;
    } else {
        v->raw_u64 = (uint64_t)sign_extend_u64(u, rsz);
    }
    return true;
}

static bool ep_val_truthy(NatExprParser *ep, NatVal *v) {
    if (!ep_to_rvalue(ep, v)) { return false; }
    if (v->is_float) { return v->fval != 0.0; }
    return v->raw_u64 != 0u;
}

static double ep_val_as_double(const NatVal *v) {
    if (v->is_float) { return v->fval; }
    if (v->is_unsigned) { return (double)v->raw_u64; }
    return (double)(int64_t)v->raw_u64;
}

static NatVal ep_make_i64(int64_t x) {
    NatVal v;
    memset(&v, 0, sizeof(v));
    v.raw_u64 = (uint64_t)x;
    (void)snprintf(v.type_name, sizeof(v.type_name), "int64_t");
    return v;
}

static NatVal ep_make_u64(uint64_t x) {
    NatVal v;
    memset(&v, 0, sizeof(v));
    v.raw_u64 = x;
    v.is_unsigned = true;
    (void)snprintf(v.type_name, sizeof(v.type_name), "uint64_t");
    return v;
}

static NatVal ep_make_f64(double x) {
    NatVal v;
    memset(&v, 0, sizeof(v));
    v.is_float = true;
    v.fval = x;
    (void)snprintf(v.type_name, sizeof(v.type_name), "double");
    return v;
}

static NatVal ep_parse_ternary(NatExprParser *ep);

typedef struct NatCastSpec {
    bool valid;
    bool is_ptr;
    bool is_float;
    bool is_unsigned;
    bool is_bool;
    size_t byte_size;
    char label[64];
} NatCastSpec;

static bool ep_match_kw(const char **pp, const char *kw) {
    const char *p = *pp;
    while (*p != '\0' && isspace((unsigned char)*p)) { p++; }
    size_t klen = strlen(kw);
    if (strncmp(p, kw, klen) == 0 && !isalnum((unsigned char)p[klen]) && p[klen] != '_') {
        *pp = p + klen;
        return true;
    }
    return false;
}

static NatCastSpec ep_try_parse_type_spec(const char **pp) {
    NatCastSpec cs;
    memset(&cs, 0, sizeof(cs));
    const char *p = *pp;
    bool saw_signed = false, saw_unsigned = false;
    bool saw_short = false, saw_int = false, saw_char = false;
    bool saw_void = false, saw_float = false, saw_double = false, saw_bool = false;
    int long_count = 0;
    size_t fixed_sz = 0u;
    bool fixed_unsigned = false;
    const char *fixed_name = NULL;
    bool saw_tag = false;

    for (;;) {
        if (ep_match_kw(&p, "const") || ep_match_kw(&p, "volatile") || ep_match_kw(&p, "restrict")) {
            continue;
        }
        if (ep_match_kw(&p, "signed")) { saw_signed = true; continue; }
        if (ep_match_kw(&p, "unsigned")) { saw_unsigned = true; continue; }
        if (ep_match_kw(&p, "short")) { saw_short = true; continue; }
        if (ep_match_kw(&p, "long")) { long_count++; continue; }
        if (ep_match_kw(&p, "int")) { saw_int = true; continue; }
        if (ep_match_kw(&p, "char")) { saw_char = true; continue; }
        if (ep_match_kw(&p, "void")) { saw_void = true; continue; }
        if (ep_match_kw(&p, "float")) { saw_float = true; continue; }
        if (ep_match_kw(&p, "double")) { saw_double = true; continue; }
        if (ep_match_kw(&p, "_Bool") || ep_match_kw(&p, "bool")) { saw_bool = true; continue; }
        if (ep_match_kw(&p, "int8_t")) { fixed_sz = 1u; fixed_name = "int8_t"; break; }
        if (ep_match_kw(&p, "uint8_t")) { fixed_sz = 1u; fixed_unsigned = true; fixed_name = "uint8_t"; break; }
        if (ep_match_kw(&p, "int16_t")) { fixed_sz = 2u; fixed_name = "int16_t"; break; }
        if (ep_match_kw(&p, "uint16_t")) { fixed_sz = 2u; fixed_unsigned = true; fixed_name = "uint16_t"; break; }
        if (ep_match_kw(&p, "int32_t")) { fixed_sz = 4u; fixed_name = "int32_t"; break; }
        if (ep_match_kw(&p, "uint32_t")) { fixed_sz = 4u; fixed_unsigned = true; fixed_name = "uint32_t"; break; }
        if (ep_match_kw(&p, "int64_t") || ep_match_kw(&p, "ssize_t") ||
            ep_match_kw(&p, "intptr_t") || ep_match_kw(&p, "ptrdiff_t")) {
            fixed_sz = 8u; fixed_name = "int64_t"; break;
        }
        if (ep_match_kw(&p, "uint64_t") || ep_match_kw(&p, "size_t") || ep_match_kw(&p, "uintptr_t")) {
            fixed_sz = 8u; fixed_unsigned = true; fixed_name = "uint64_t"; break;
        }
        if (ep_match_kw(&p, "struct") || ep_match_kw(&p, "union") || ep_match_kw(&p, "enum")) {
            while (*p != '\0' && isspace((unsigned char)*p)) { p++; }
            if (isalpha((unsigned char)*p) || *p == '_') {
                while (isalnum((unsigned char)*p) || *p == '_') { p++; }
                saw_tag = true;
            }
            break;
        }
        break;
    }

    bool any_base = saw_signed || saw_unsigned || saw_short || saw_int || saw_char ||
                    saw_void || saw_float || saw_double || saw_bool || long_count > 0 ||
                    fixed_sz > 0u || saw_tag;
    if (!any_base) { return cs; }

    int stars = 0;
    for (;;) {
        while (*p != '\0' && isspace((unsigned char)*p)) { p++; }
        if (*p == '*') {
            stars++;
            p++;
            while (ep_match_kw(&p, "const") || ep_match_kw(&p, "volatile") || ep_match_kw(&p, "restrict")) {}
        } else {
            break;
        }
    }
    while (*p != '\0' && isspace((unsigned char)*p)) { p++; }
    if (*p != ')') { return cs; }
    p++; /* consume ')' */

    cs.valid = true;
    if (stars > 0) {
        cs.is_ptr = true;
        cs.is_unsigned = true;
        cs.byte_size = 8u;
        (void)snprintf(cs.label, sizeof(cs.label), "void *");
    } else if (saw_void || saw_tag) {
        cs.valid = false;
        return cs;
    } else if (saw_bool) {
        cs.is_bool = true;
        cs.is_unsigned = true;
        cs.byte_size = 1u;
        (void)snprintf(cs.label, sizeof(cs.label), "bool");
    } else if (saw_float) {
        cs.is_float = true;
        cs.byte_size = 4u;
        (void)snprintf(cs.label, sizeof(cs.label), "float");
    } else if (saw_double) {
        cs.is_float = true;
        cs.byte_size = 8u;
        (void)snprintf(cs.label, sizeof(cs.label), "double");
    } else if (fixed_sz > 0u) {
        cs.byte_size = fixed_sz;
        cs.is_unsigned = fixed_unsigned;
        (void)snprintf(cs.label, sizeof(cs.label), "%s", fixed_name != NULL ? fixed_name : "int64_t");
    } else if (saw_char) {
        cs.byte_size = 1u;
        cs.is_unsigned = saw_unsigned;
        (void)snprintf(cs.label, sizeof(cs.label), "%s", saw_unsigned ? "unsigned char" : "char");
    } else if (saw_short) {
        cs.byte_size = 2u;
        cs.is_unsigned = saw_unsigned;
        (void)snprintf(cs.label, sizeof(cs.label), "%s", saw_unsigned ? "unsigned short" : "short");
    } else if (long_count >= 1) {
        cs.byte_size = 8u;
        cs.is_unsigned = saw_unsigned;
        (void)snprintf(cs.label, sizeof(cs.label), "%s",
                       saw_unsigned ? (long_count >= 2 ? "unsigned long long" : "unsigned long")
                                    : (long_count >= 2 ? "long long" : "long"));
    } else {
        cs.byte_size = 4u;
        cs.is_unsigned = saw_unsigned;
        (void)snprintf(cs.label, sizeof(cs.label), "%s", saw_unsigned ? "unsigned int" : "int");
    }
    *pp = p;
    return cs;
}

static NatVal ep_apply_cast(const NatCastSpec *cs, NatVal v) {
    NatVal out;
    memset(&out, 0, sizeof(out));
    (void)snprintf(out.type_name, sizeof(out.type_name), "%s", cs->label);
    if (cs->is_float) {
        double d = ep_val_as_double(&v);
        out.is_float = true;
        out.fval = (cs->byte_size == 4u) ? (double)(float)d : d;
        return out;
    }
    if (cs->is_bool) {
        out.is_unsigned = true;
        out.raw_u64 = (v.is_float ? (v.fval != 0.0) : (v.raw_u64 != 0u)) ? 1u : 0u;
        return out;
    }
    uint64_t bits = 0u;
    if (v.is_float) {
        bits = cs->is_unsigned ? (uint64_t)v.fval : (uint64_t)(int64_t)v.fval;
    } else {
        bits = v.raw_u64;
    }
    if (cs->is_ptr) {
        out.is_ptr = true;
        out.is_unsigned = true;
        out.raw_u64 = bits;
        return out;
    }
    out.is_unsigned = cs->is_unsigned;
    if (cs->byte_size == 1u) {
        out.raw_u64 = cs->is_unsigned ? (bits & 0xffu) : (uint64_t)(int64_t)(int8_t)bits;
    } else if (cs->byte_size == 2u) {
        out.raw_u64 = cs->is_unsigned ? (bits & 0xffffu) : (uint64_t)(int64_t)(int16_t)bits;
    } else if (cs->byte_size == 4u) {
        out.raw_u64 = cs->is_unsigned ? (bits & 0xffffffffu) : (uint64_t)(int64_t)(int32_t)bits;
    } else {
        out.raw_u64 = bits;
    }
    return out;
}

static NatVal ep_parse_primary(NatExprParser *ep) {
    ep_skip_ws(ep);
    NatVal zero;
    memset(&zero, 0, sizeof(zero));
    if (ep->err || ep->depth > 64u) { ep->err = true; return zero; }
    ep->depth++;

    if (*ep->p == '(') {
        ep->p++;
        NatVal inner = ep_parse_ternary(ep);
        ep_skip_ws(ep);
        if (*ep->p != ')') { ep->err = true; ep->depth--; return zero; }
        ep->p++;
        ep->depth--;
        return inner;
    }

    if (*ep->p == '$') {
        ep->p++;
        const char *st = ep->p;
        while (*ep->p != '\0' && (isalnum((unsigned char)*ep->p) || *ep->p == '_')) { ep->p++; }
        size_t nlen = (size_t)(ep->p - st);
        if (nlen == 0u || nlen >= 32u) { ep->err = true; ep->depth--; return zero; }
        char rname[32];
        memcpy(rname, st, nlen);
        rname[nlen] = '\0';
        uint64_t rv = 0u;
        if (!nat_read_named_reg(ep->s, rname, &rv)) { ep->err = true; ep->depth--; return zero; }
        ep->depth--;
        return ep_make_u64(rv);
    }

    if (*ep->p == '\'') {
        ep->p++;
        int ch = 0;
        if (*ep->p == '\\' && ep->p[1] != '\0') {
            ep->p++;
            switch (*ep->p) {
            case 'n': ch = '\n'; break;
            case 't': ch = '\t'; break;
            case 'r': ch = '\r'; break;
            case '0': ch = '\0'; break;
            case '\\': ch = '\\'; break;
            case '\'': ch = '\''; break;
            default: ch = (unsigned char)*ep->p; break;
            }
            ep->p++;
        } else if (*ep->p != '\0') {
            ch = (unsigned char)*ep->p++;
        } else {
            ep->err = true; ep->depth--; return zero;
        }
        if (*ep->p != '\'') { ep->err = true; ep->depth--; return zero; }
        ep->p++;
        ep->depth--;
        return ep_make_i64((int64_t)ch);
    }

    if (isdigit((unsigned char)*ep->p)) {
        const char *st = ep->p;
        if (st[0] == '0' && (st[1] == 'b' || st[1] == 'B')) {
            ep->p += 2;
            uint64_t val = 0u;
            bool any = false;
            while (*ep->p == '0' || *ep->p == '1') {
                val = (val << 1) | (uint64_t)(*ep->p - '0');
                ep->p++;
                any = true;
            }
            if (!any) { ep->err = true; ep->depth--; return zero; }
            bool is_u = false;
            while (*ep->p == 'u' || *ep->p == 'U' || *ep->p == 'l' || *ep->p == 'L') {
                if (*ep->p == 'u' || *ep->p == 'U') { is_u = true; }
                ep->p++;
            }
            ep->depth--;
            return is_u ? ep_make_u64(val) : ep_make_i64((int64_t)val);
        }
        /* Check if floating-point literal (not hex) */
        bool is_hex = (st[0] == '0' && (st[1] == 'x' || st[1] == 'X'));
        bool is_fp = false;
        if (!is_hex) {
            const char *q = st;
            while (isdigit((unsigned char)*q)) { q++; }
            if (*q == '.' || *q == 'e' || *q == 'E') { is_fp = true; }
        }
        if (is_fp) {
            char *endp = NULL;
            double dv = strtod(st, &endp);
            if (endp == st) { ep->err = true; ep->depth--; return zero; }
            ep->p = endp;
            if (*ep->p == 'f' || *ep->p == 'F' || *ep->p == 'l' || *ep->p == 'L') { ep->p++; }
            ep->depth--;
            return ep_make_f64(dv);
        }
        char *endp = NULL;
        unsigned long long uval = strtoull(st, &endp, 0);
        if (endp == st) { ep->err = true; ep->depth--; return zero; }
        ep->p = endp;
        bool is_u = is_hex && uval > (unsigned long long)INT64_MAX;
        while (*ep->p == 'u' || *ep->p == 'U' || *ep->p == 'l' || *ep->p == 'L') {
            if (*ep->p == 'u' || *ep->p == 'U') { is_u = true; }
            ep->p++;
        }
        ep->depth--;
        return is_u ? ep_make_u64((uint64_t)uval) : ep_make_i64((int64_t)uval);
    }

    if (isalpha((unsigned char)*ep->p) || *ep->p == '_') {
        const char *st = ep->p;
        while (*ep->p != '\0' && (isalnum((unsigned char)*ep->p) || *ep->p == '_')) { ep->p++; }
        size_t blen = (size_t)(ep->p - st);
        if (blen == 0u || blen >= 128u) { ep->err = true; ep->depth--; return zero; }
        char ident[128];
        memcpy(ident, st, blen);
        ident[blen] = '\0';

        if (strcmp(ident, "true") == 0) { ep->depth--; return ep_make_i64(1); }
        if (strcmp(ident, "false") == 0) { ep->depth--; return ep_make_i64(0); }
        if (strcmp(ident, "NULL") == 0) {
            NatVal nv = ep_make_u64(0u);
            nv.is_ptr = true;
            (void)snprintf(nv.type_name, sizeof(nv.type_name), "void *");
            ep->depth--;
            return nv;
        }

        const DbgVar *var = NULL;
        const NatFrame *fr = (ep->frame_idx < ep->s->frame_count)
                                 ? &ep->s->frames[ep->frame_idx]
                                 : NULL;
        if (fr != NULL && fr->dfunc != NULL) {
            for (size_t i = 0u; i < fr->dfunc->var_count; i++) {
                if (fr->dfunc->vars[i].name != NULL &&
                    strcmp(fr->dfunc->vars[i].name, ident) == 0) {
                    var = &fr->dfunc->vars[i];
                    break;
                }
            }
        }
        if (var == NULL) { var = dbg_dwarf_find_global(&ep->s->dw, ident); }
        if (var != NULL) {
            uint64_t addr = 0u, rval = 0u;
            bool in_reg = false;
            if (!nat_session_resolve_var(ep->s, ep->frame_idx, var, &addr, &rval, &in_reg)) {
                ep->err = true; ep->depth--; return zero;
            }
            NatVal lv;
            memset(&lv, 0, sizeof(lv));
            lv.is_lvalue = true;
            lv.in_reg = in_reg;
            lv.addr = addr;
            lv.raw_u64 = rval;
            lv.type = nat_unwrap_type(&ep->s->dw, var->type_off);
            ep->depth--;
            return lv;
        }
        const DbgSym *sym = dbg_dwarf_find_sym_by_name(&ep->s->dw, ident);
        if (sym != NULL) {
            NatVal lv;
            memset(&lv, 0, sizeof(lv));
            lv.is_lvalue = true;
            lv.addr = nat_to_runtime(ep->s, sym->addr);
            lv.type = NULL;
            ep->depth--;
            return lv;
        }
    }

    ep->err = true;
    ep->depth--;
    return zero;
}

static NatVal ep_parse_postfix(NatExprParser *ep) {
    NatVal v = ep_parse_primary(ep);
    while (!ep->err) {
        ep_skip_ws(ep);
        if (*ep->p == '.' || (ep->p[0] == '-' && ep->p[1] == '>')) {
            bool is_arrow = (*ep->p == '-');
            ep->p += is_arrow ? 2 : 1;
            ep_skip_ws(ep);
            if (is_arrow) {
                if (v.type == NULL || v.type->kind != DBG_TY_PTR) { ep->err = true; return v; }
                uint64_t pv = v.raw_u64;
                if (v.is_lvalue && !v.in_reg) {
                    if (!dbg_target_read_mem(ep->s->target, v.addr, &pv, 8u)) {
                        ep->err = true; return v;
                    }
                }
                v.is_lvalue = true;
                v.in_reg = false;
                v.addr = pv;
                v.type = nat_unwrap_type(&ep->s->dw, v.type->ref_type_off);
            }
            if (!v.is_lvalue || v.type == NULL ||
                (v.type->kind != DBG_TY_STRUCT && v.type->kind != DBG_TY_UNION)) {
                ep->err = true; return v;
            }
            const char *ms = ep->p;
            while (*ep->p != '\0' && (isalnum((unsigned char)*ep->p) || *ep->p == '_')) { ep->p++; }
            size_t mlen = (size_t)(ep->p - ms);
            const DbgMember *found = NULL;
            for (size_t i = 0u; i < v.type->member_count; i++) {
                if (v.type->members[i].name != NULL &&
                    strlen(v.type->members[i].name) == mlen &&
                    memcmp(v.type->members[i].name, ms, mlen) == 0) {
                    found = &v.type->members[i];
                    break;
                }
            }
            if (found == NULL) { ep->err = true; return v; }
            v.addr += (uint64_t)found->offset;
            v.type = nat_unwrap_type(&ep->s->dw, found->type_off);
        } else if (*ep->p == '[') {
            ep->p++;
            NatVal idx_v = ep_parse_ternary(ep);
            ep_skip_ws(ep);
            if (ep->err || *ep->p != ']' || !ep_to_rvalue(ep, &idx_v)) {
                ep->err = true; return v;
            }
            ep->p++;
            int64_t idx = (int64_t)idx_v.raw_u64;
            if (v.type == NULL) { ep->err = true; return v; }
            if (v.type->kind == DBG_TY_PTR) {
                uint64_t pv = v.raw_u64;
                if (v.is_lvalue && !v.in_reg) {
                    if (!dbg_target_read_mem(ep->s->target, v.addr, &pv, 8u)) {
                        ep->err = true; return v;
                    }
                }
                v.addr = pv;
                v.is_lvalue = true;
                v.in_reg = false;
                v.type = nat_unwrap_type(&ep->s->dw, v.type->ref_type_off);
            } else if (v.type->kind == DBG_TY_ARRAY && v.is_lvalue) {
                v.type = nat_unwrap_type(&ep->s->dw, v.type->ref_type_off);
            } else {
                ep->err = true; return v;
            }
            uint32_t esz = nat_type_size(&ep->s->dw, v.type);
            v.addr = (uint64_t)((int64_t)v.addr + idx * (int64_t)esz);
        } else {
            break;
        }
    }
    return v;
}

static NatVal ep_parse_unary(NatExprParser *ep) {
    ep_skip_ws(ep);
    NatVal zero;
    memset(&zero, 0, sizeof(zero));
    if (ep->err || ep->depth > 64u) { ep->err = true; return zero; }
    ep->depth++;

    if (*ep->p == '(') {
        const char *save = ep->p + 1;
        NatCastSpec cs = ep_try_parse_type_spec(&save);
        if (cs.valid) {
            ep->p = save;
            NatVal inner = ep_parse_unary(ep);
            if (ep->err || !ep_to_rvalue(ep, &inner)) { ep->depth--; return zero; }
            ep->depth--;
            return ep_apply_cast(&cs, inner);
        }
    }
    if (ep_match_kw(&ep->p, "sizeof")) {
        ep_skip_ws(ep);
        if (*ep->p == '(') {
            const char *save = ep->p + 1;
            NatCastSpec cs = ep_try_parse_type_spec(&save);
            if (cs.valid) {
                ep->p = save;
                ep->depth--;
                return ep_make_u64((uint64_t)cs.byte_size);
            }
            ep->p++;
            NatVal inner = ep_parse_ternary(ep);
            ep_skip_ws(ep);
            if (ep->err || *ep->p != ')') { ep->err = true; ep->depth--; return zero; }
            ep->p++;
            uint32_t sz = inner.type != NULL ? nat_type_size(&ep->s->dw, inner.type) : 8u;
            ep->depth--;
            return ep_make_u64((uint64_t)sz);
        }
        NatVal inner = ep_parse_unary(ep);
        if (ep->err) { ep->depth--; return zero; }
        uint32_t sz = inner.type != NULL ? nat_type_size(&ep->s->dw, inner.type) : 8u;
        ep->depth--;
        return ep_make_u64((uint64_t)sz);
    }
    if (*ep->p == '&') {
        ep->p++;
        NatVal inner = ep_parse_unary(ep);
        if (ep->err || !inner.is_lvalue || inner.in_reg) { ep->err = true; ep->depth--; return zero; }
        NatVal ptr = ep_make_u64(inner.addr);
        ptr.is_ptr = true;
        (void)snprintf(ptr.type_name, sizeof(ptr.type_name), "void *");
        ep->depth--;
        return ptr;
    }
    if (*ep->p == '*') {
        ep->p++;
        NatVal inner = ep_parse_unary(ep);
        if (ep->err) { ep->depth--; return zero; }
        const DbgType *orig_ty = inner.type;
        if (!ep_to_rvalue(ep, &inner)) { ep->depth--; return zero; }
        NatVal deref;
        memset(&deref, 0, sizeof(deref));
        deref.is_lvalue = true;
        deref.addr = inner.raw_u64;
        if (orig_ty != NULL && (orig_ty->kind == DBG_TY_PTR || orig_ty->kind == DBG_TY_ARRAY)) {
            deref.type = nat_unwrap_type(&ep->s->dw, orig_ty->ref_type_off);
        }
        ep->depth--;
        return deref;
    }
    if (*ep->p == '+') {
        ep->p++;
        NatVal inner = ep_parse_unary(ep);
        if (ep->err || !ep_to_rvalue(ep, &inner)) { ep->depth--; return zero; }
        ep->depth--;
        return inner;
    }
    if (*ep->p == '-') {
        ep->p++;
        NatVal inner = ep_parse_unary(ep);
        if (ep->err || !ep_to_rvalue(ep, &inner)) { ep->depth--; return zero; }
        ep->depth--;
        if (inner.is_float) { return ep_make_f64(-inner.fval); }
        return ep_make_i64((int64_t)(0u - inner.raw_u64));
    }
    if (*ep->p == '~') {
        ep->p++;
        NatVal inner = ep_parse_unary(ep);
        if (ep->err || !ep_to_rvalue(ep, &inner) || inner.is_float) {
            ep->err = true; ep->depth--; return zero;
        }
        ep->depth--;
        return inner.is_unsigned ? ep_make_u64(~inner.raw_u64) : ep_make_i64((int64_t)(~inner.raw_u64));
    }
    if (*ep->p == '!') {
        ep->p++;
        NatVal inner = ep_parse_unary(ep);
        bool t = ep_val_truthy(ep, &inner);
        ep->depth--;
        return ep_make_i64(t ? 0 : 1);
    }

    NatVal res = ep_parse_postfix(ep);
    ep->depth--;
    return res;
}

static NatVal ep_parse_mul(NatExprParser *ep) {
    NatVal lhs = ep_parse_unary(ep);
    while (!ep->err) {
        ep_skip_ws(ep);
        char op = *ep->p;
        if (op != '*' && op != '/' && op != '%') { break; }
        ep->p++;
        NatVal rhs = ep_parse_unary(ep);
        if (ep->err || !ep_to_rvalue(ep, &lhs) || !ep_to_rvalue(ep, &rhs)) { break; }
        if (lhs.is_float || rhs.is_float) {
            if (op == '%') { ep->err = true; break; }
            double a = ep_val_as_double(&lhs);
            double b = ep_val_as_double(&rhs);
            lhs = ep_make_f64(op == '*' ? (a * b) : (a / b));
        } else if (op == '*') {
            bool uns = lhs.is_unsigned || rhs.is_unsigned;
            uint64_t res = lhs.raw_u64 * rhs.raw_u64;
            lhs = uns ? ep_make_u64(res) : ep_make_i64((int64_t)res);
        } else {
            if (rhs.raw_u64 == 0u) { ep->err = true; break; }
            bool uns = lhs.is_unsigned || rhs.is_unsigned;
            if (uns) {
                lhs = ep_make_u64(op == '/' ? (lhs.raw_u64 / rhs.raw_u64) : (lhs.raw_u64 % rhs.raw_u64));
            } else {
                int64_t a = (int64_t)lhs.raw_u64;
                int64_t b = (int64_t)rhs.raw_u64;
                if (a == INT64_MIN && b == -1) { ep->err = true; break; }
                lhs = ep_make_i64(op == '/' ? (a / b) : (a % b));
            }
        }
    }
    return lhs;
}

static NatVal ep_parse_add(NatExprParser *ep) {
    NatVal lhs = ep_parse_mul(ep);
    while (!ep->err) {
        ep_skip_ws(ep);
        char op = *ep->p;
        if ((op != '+' && op != '-') || (op == '-' && ep->p[1] == '>')) { break; }
        ep->p++;
        NatVal rhs = ep_parse_mul(ep);
        if (ep->err || !ep_to_rvalue(ep, &lhs) || !ep_to_rvalue(ep, &rhs)) { break; }
        if (lhs.is_float || rhs.is_float) {
            double a = ep_val_as_double(&lhs);
            double b = ep_val_as_double(&rhs);
            lhs = ep_make_f64(op == '+' ? (a + b) : (a - b));
        } else if (lhs.is_ptr && !rhs.is_ptr && lhs.type != NULL &&
                   (lhs.type->kind == DBG_TY_PTR || lhs.type->kind == DBG_TY_ARRAY)) {
            const DbgType *elem = nat_unwrap_type(&ep->s->dw, lhs.type->ref_type_off);
            uint64_t esz = (elem != NULL) ? (uint64_t)nat_type_size(&ep->s->dw, elem) : 1u;
            uint64_t delta = rhs.raw_u64 * esz;
            lhs.raw_u64 = (op == '+') ? (lhs.raw_u64 + delta) : (lhs.raw_u64 - delta);
        } else {
            bool uns = lhs.is_unsigned || rhs.is_unsigned;
            uint64_t res = (op == '+') ? (lhs.raw_u64 + rhs.raw_u64) : (lhs.raw_u64 - rhs.raw_u64);
            lhs = uns ? ep_make_u64(res) : ep_make_i64((int64_t)res);
        }
    }
    return lhs;
}

static NatVal ep_parse_shift(NatExprParser *ep) {
    NatVal lhs = ep_parse_add(ep);
    while (!ep->err) {
        ep_skip_ws(ep);
        bool shl = (ep->p[0] == '<' && ep->p[1] == '<');
        bool shr = (ep->p[0] == '>' && ep->p[1] == '>');
        if (!shl && !shr) { break; }
        ep->p += 2;
        NatVal rhs = ep_parse_add(ep);
        if (ep->err || !ep_to_rvalue(ep, &lhs) || !ep_to_rvalue(ep, &rhs) ||
            lhs.is_float || rhs.is_float) {
            ep->err = true; break;
        }
        unsigned amt = (unsigned)(rhs.raw_u64 & 63u);
        if (shl) {
            uint64_t res = lhs.raw_u64 << amt;
            lhs = lhs.is_unsigned ? ep_make_u64(res) : ep_make_i64((int64_t)res);
        } else if (lhs.is_unsigned) {
            lhs = ep_make_u64(lhs.raw_u64 >> amt);
        } else {
            int64_t a = (int64_t)lhs.raw_u64;
            uint64_t u = (uint64_t)a >> amt;
            if (a < 0 && amt > 0u) { u |= (~(uint64_t)0u) << (64u - amt); }
            lhs = ep_make_i64((int64_t)u);
        }
    }
    return lhs;
}

static NatVal ep_parse_rel(NatExprParser *ep) {
    NatVal lhs = ep_parse_shift(ep);
    while (!ep->err) {
        ep_skip_ws(ep);
        int kind = 0;
        if (ep->p[0] == '<' && ep->p[1] == '=') { kind = 1; ep->p += 2; }
        else if (ep->p[0] == '>' && ep->p[1] == '=') { kind = 2; ep->p += 2; }
        else if (ep->p[0] == '<' && ep->p[1] != '<') { kind = 3; ep->p += 1; }
        else if (ep->p[0] == '>' && ep->p[1] != '>') { kind = 4; ep->p += 1; }
        else { break; }
        NatVal rhs = ep_parse_shift(ep);
        if (ep->err || !ep_to_rvalue(ep, &lhs) || !ep_to_rvalue(ep, &rhs)) { break; }
        bool r = false;
        if (lhs.is_float || rhs.is_float) {
            double a = ep_val_as_double(&lhs), b = ep_val_as_double(&rhs);
            if (kind == 1) { r = a <= b; } else if (kind == 2) { r = a >= b; }
            else if (kind == 3) { r = a < b; } else { r = a > b; }
        } else if (lhs.is_unsigned || rhs.is_unsigned) {
            uint64_t a = lhs.raw_u64, b = rhs.raw_u64;
            if (kind == 1) { r = a <= b; } else if (kind == 2) { r = a >= b; }
            else if (kind == 3) { r = a < b; } else { r = a > b; }
        } else {
            int64_t a = (int64_t)lhs.raw_u64, b = (int64_t)rhs.raw_u64;
            if (kind == 1) { r = a <= b; } else if (kind == 2) { r = a >= b; }
            else if (kind == 3) { r = a < b; } else { r = a > b; }
        }
        lhs = ep_make_i64(r ? 1 : 0);
    }
    return lhs;
}

static NatVal ep_parse_eq(NatExprParser *ep) {
    NatVal lhs = ep_parse_rel(ep);
    while (!ep->err) {
        ep_skip_ws(ep);
        bool is_eq = (ep->p[0] == '=' && ep->p[1] == '=');
        bool is_ne = (ep->p[0] == '!' && ep->p[1] == '=');
        if (!is_eq && !is_ne) { break; }
        ep->p += 2;
        NatVal rhs = ep_parse_rel(ep);
        if (ep->err || !ep_to_rvalue(ep, &lhs) || !ep_to_rvalue(ep, &rhs)) { break; }
        bool eq = (lhs.is_float || rhs.is_float)
                      ? (ep_val_as_double(&lhs) == ep_val_as_double(&rhs))
                      : (lhs.raw_u64 == rhs.raw_u64);
        lhs = ep_make_i64((is_eq ? eq : !eq) ? 1 : 0);
    }
    return lhs;
}

static NatVal ep_parse_bitand(NatExprParser *ep) {
    NatVal lhs = ep_parse_eq(ep);
    while (!ep->err) {
        ep_skip_ws(ep);
        if (ep->p[0] != '&' || ep->p[1] == '&') { break; }
        ep->p++;
        NatVal rhs = ep_parse_eq(ep);
        if (ep->err || !ep_to_rvalue(ep, &lhs) || !ep_to_rvalue(ep, &rhs) ||
            lhs.is_float || rhs.is_float) {
            ep->err = true; break;
        }
        bool uns = lhs.is_unsigned || rhs.is_unsigned;
        lhs = uns ? ep_make_u64(lhs.raw_u64 & rhs.raw_u64)
                  : ep_make_i64((int64_t)(lhs.raw_u64 & rhs.raw_u64));
    }
    return lhs;
}

static NatVal ep_parse_bitxor(NatExprParser *ep) {
    NatVal lhs = ep_parse_bitand(ep);
    while (!ep->err) {
        ep_skip_ws(ep);
        if (ep->p[0] != '^') { break; }
        ep->p++;
        NatVal rhs = ep_parse_bitand(ep);
        if (ep->err || !ep_to_rvalue(ep, &lhs) || !ep_to_rvalue(ep, &rhs) ||
            lhs.is_float || rhs.is_float) {
            ep->err = true; break;
        }
        bool uns = lhs.is_unsigned || rhs.is_unsigned;
        lhs = uns ? ep_make_u64(lhs.raw_u64 ^ rhs.raw_u64)
                  : ep_make_i64((int64_t)(lhs.raw_u64 ^ rhs.raw_u64));
    }
    return lhs;
}

static NatVal ep_parse_bitor(NatExprParser *ep) {
    NatVal lhs = ep_parse_bitxor(ep);
    while (!ep->err) {
        ep_skip_ws(ep);
        if (ep->p[0] != '|' || ep->p[1] == '|') { break; }
        ep->p++;
        NatVal rhs = ep_parse_bitxor(ep);
        if (ep->err || !ep_to_rvalue(ep, &lhs) || !ep_to_rvalue(ep, &rhs) ||
            lhs.is_float || rhs.is_float) {
            ep->err = true; break;
        }
        bool uns = lhs.is_unsigned || rhs.is_unsigned;
        lhs = uns ? ep_make_u64(lhs.raw_u64 | rhs.raw_u64)
                  : ep_make_i64((int64_t)(lhs.raw_u64 | rhs.raw_u64));
    }
    return lhs;
}

static NatVal ep_parse_logand(NatExprParser *ep) {
    NatVal lhs = ep_parse_bitor(ep);
    while (!ep->err) {
        ep_skip_ws(ep);
        if (ep->p[0] != '&' || ep->p[1] != '&') { break; }
        ep->p += 2;
        bool lt = ep_val_truthy(ep, &lhs);
        if (ep->err) { break; }
        if (!lt) {
            /* Short-circuit: parse syntax without failing on memory deref if needed */
            NatExprParser skip = *ep;
            (void)ep_parse_bitor(&skip);
            ep->p = skip.p;
            lhs = ep_make_i64(0);
            continue;
        }
        NatVal rhs = ep_parse_bitor(ep);
        bool rt = ep_val_truthy(ep, &rhs);
        lhs = ep_make_i64(rt ? 1 : 0);
    }
    return lhs;
}

static NatVal ep_parse_logor(NatExprParser *ep) {
    NatVal lhs = ep_parse_logand(ep);
    while (!ep->err) {
        ep_skip_ws(ep);
        if (ep->p[0] != '|' || ep->p[1] != '|') { break; }
        ep->p += 2;
        bool lt = ep_val_truthy(ep, &lhs);
        if (ep->err) { break; }
        if (lt) {
            NatExprParser skip = *ep;
            (void)ep_parse_logand(&skip);
            ep->p = skip.p;
            lhs = ep_make_i64(1);
            continue;
        }
        NatVal rhs = ep_parse_logand(ep);
        bool rt = ep_val_truthy(ep, &rhs);
        lhs = ep_make_i64(rt ? 1 : 0);
    }
    return lhs;
}

static NatVal ep_parse_ternary(NatExprParser *ep) {
    NatVal cond = ep_parse_logor(ep);
    if (ep->err) { return cond; }
    ep_skip_ws(ep);
    if (*ep->p != '?') { return cond; }
    ep->p++;
    bool ct = ep_val_truthy(ep, &cond);
    if (ep->err) { return cond; }
    NatVal tval = ep_parse_ternary(ep);
    ep_skip_ws(ep);
    if (*ep->p != ':') { ep->err = true; return cond; }
    ep->p++;
    NatVal fval = ep_parse_ternary(ep);
    return ct ? tval : fval;
}

bool nat_eval_expr(const NatSession *s, size_t frame_idx, const char *expr, NatVal *out_val) {
    if (s == NULL || expr == NULL || out_val == NULL) { return false; }
    NatExprParser ep;
    memset(&ep, 0, sizeof(ep));
    ep.s = s;
    ep.frame_idx = frame_idx;
    ep.p = expr;
    NatVal v = ep_parse_ternary(&ep);
    ep_skip_ws(&ep);
    if (ep.err || *ep.p != '\0') { return false; }
    *out_val = v;
    return true;
}

bool nat_eval_cond_truthy(const NatSession *s, size_t frame_idx, const char *expr,
                          bool *out_truthy) {
    if (out_truthy == NULL) { return false; }
    NatExprParser ep;
    memset(&ep, 0, sizeof(ep));
    ep.s = s;
    ep.frame_idx = frame_idx;
    ep.p = expr;
    NatVal v = ep_parse_ternary(&ep);
    ep_skip_ws(&ep);
    if (ep.err || *ep.p != '\0') { return false; }
    bool t = ep_val_truthy(&ep, &v);
    if (ep.err) { return false; }
    *out_truthy = t;
    return true;
}

/* =========================================================================
 * Shared Source-Level Stepping & Step-Out Helpers
 * ========================================================================= */

bool nat_step_source(NatSession *s, bool step_over, DbgStopInfo *out_stop) {
    memset(out_stop, 0, sizeof(*out_stop));
    const char *start_file = s->frame_count > 0u ? s->frames[0].src_file : NULL;
    uint32_t start_line = s->frame_count > 0u ? s->frames[0].src_line : 0u;
    uint64_t start_fp = s->regs.fp;
    uint64_t start_sp = s->regs.sp;
    uint64_t start_cfa = s->frame_count > 0u ? s->frames[0].cfa : 0u;

    for (int iter = 0; iter < 512; iter++) {
        if (!dbg_target_single_step(s->target, out_stop)) { return false; }
        if (out_stop->kind == DBG_STOP_EXITED ||
            out_stop->kind == DBG_STOP_SIGNAL ||
            out_stop->kind == DBG_STOP_WATCHPOINT) {
            return true;
        }
        nat_session_unwind(s);
        if (s->frame_count == 0u) { break; }

        bool entered_callee = false;
        if (step_over && s->frame_count >= 2u) {
            if (start_fp != 0u && s->regs.fp != 0u && s->regs.fp < start_fp &&
                s->frames[1].fp == start_fp) {
                entered_callee = true;
            } else if (start_sp != 0u && s->regs.sp < start_sp &&
                       (s->frames[1].sp == start_sp ||
                        (start_cfa != 0u && s->frames[1].cfa == start_cfa))) {
                entered_callee = true;
            }
        }
        if (entered_callee) {
            uint64_t ret_a = nat_session_caller_ret_addr(s);
            if (ret_a != 0u) {
                bool had_bp = dbg_target_has_sw_bp(s->target, ret_a);
                if (had_bp || dbg_target_set_sw_bp(s->target, ret_a)) {
                    (void)dbg_target_continue(s->target, out_stop);
                    if (!had_bp) { (void)dbg_target_clear_sw_bp(s->target, ret_a); }
                    if (out_stop->kind == DBG_STOP_EXITED) { return true; }
                    nat_session_unwind(s);
                }
            }
        }
        if (s->frame_count > 0u && s->frames[0].src_line != 0u &&
            (s->frames[0].src_line != start_line || s->frames[0].src_file != start_file)) {
            out_stop->kind = DBG_STOP_STEP;
            return true;
        }
    }
    out_stop->kind = DBG_STOP_STEP;
    return true;
}

bool nat_step_out(NatSession *s, DbgStopInfo *out_stop) {
    memset(out_stop, 0, sizeof(*out_stop));
    uint64_t ret_a = nat_session_caller_ret_addr(s);
    if (ret_a == 0u) { return false; }
    bool had_bp = dbg_target_has_sw_bp(s->target, ret_a);
    if (!had_bp && !dbg_target_set_sw_bp(s->target, ret_a)) { return false; }
    bool ok = dbg_target_continue(s->target, out_stop);
    if (!had_bp && dbg_target_is_alive(s->target)) {
        (void)dbg_target_clear_sw_bp(s->target, ret_a);
    }
    if (ok && out_stop->kind != DBG_STOP_EXITED) {
        nat_session_unwind(s);
    }
    return ok;
}

/* =========================================================================
 * Source File Cache & CLI Display
 * ========================================================================= */

static const NatSrcCache *nat_load_src(NatDbg *d, const char *path) {
    if (path == NULL || path[0] == '\0') { return NULL; }
    for (size_t i = 0u; i < d->src_cache_count; i++) {
        if (strcmp(d->src_cache[i].path, path) == 0) { return &d->src_cache[i]; }
    }
    if (d->src_cache_count >= 16u) { return NULL; }
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) { return NULL; }
    NatSrcCache *sc = &d->src_cache[d->src_cache_count];
    memset(sc, 0, sizeof(*sc));
    sc->path = nat_strdup(path);

    size_t cap = 64u;
    sc->lines = (char **)malloc(cap * sizeof(char *));
    char line[2048];
    while (sc->lines != NULL && fgets(line, sizeof(line), fp) != NULL) {
        size_t l = strlen(line);
        while (l > 0u && (line[l - 1u] == '\n' || line[l - 1u] == '\r')) { line[--l] = '\0'; }
        if (sc->count == cap) {
            cap *= 2u;
            char **nl = (char **)realloc(sc->lines, cap * sizeof(char *));
            if (nl == NULL) { break; }
            sc->lines = nl;
        }
        sc->lines[sc->count++] = nat_strdup(line);
    }
    fclose(fp);
    d->src_cache_count++;
    return sc;
}

static void nat_print_source(NatDbg *d, const char *file, uint32_t cur_line,
                             uint32_t center, uint32_t radius) {
    const NatSrcCache *sc = nat_load_src(d, file);
    if (sc == NULL || sc->count == 0u) {
        if (file != NULL) { printf("  (source unavailable for %s)\n", nat_basename(file)); }
        return;
    }
    uint32_t start = (center > radius) ? (center - radius) : 1u;
    uint32_t end = center + radius;
    if ((size_t)end > sc->count) { end = (uint32_t)sc->count; }
    for (uint32_t ln = start; ln <= end; ln++) {
        const char *arrow = (ln == cur_line) ? "=>" : "  ";
        printf("%s %4u | %s\n", arrow, ln, sc->lines[ln - 1u]);
    }
}

static void nat_print_stop(NatDbg *d, const char *prefix) {
    nat_session_unwind(&d->ses);
    d->sel_frame = 0u;
    if (d->ses.frame_count == 0u) {
        printf("%s\n", prefix);
        return;
    }
    const NatFrame *f0 = &d->ses.frames[0];
    const char *fn = f0->sym_name != NULL ? f0->sym_name : "<unknown>";
    if (f0->src_file != NULL && f0->src_line > 0u) {
        printf("%s at %s() (%s:%u) [0x%" PRIx64 "]\n",
               prefix, fn, nat_basename(f0->src_file), f0->src_line, f0->pc);
        nat_print_source(d, f0->src_file, f0->src_line, f0->src_line, 2u);
    } else {
        printf("%s at %s+0x%" PRIx64 " [0x%" PRIx64 "]\n",
               prefix, fn, f0->sym_off, f0->pc);
    }
}

static bool nat_read_cmd(NatDbg *d, char *buf, size_t cap) {
    if (d->ex_idx < d->ex_count) {
        (void)snprintf(buf, cap, "%s", d->ex_cmds[d->ex_idx++]);
        return true;
    }
    printf("(zdb) ");
    fflush(stdout);
    if (fgets(buf, (int)cap, stdin) == NULL) { return false; }
    size_t l = strlen(buf);
    while (l > 0u && (buf[l - 1u] == '\n' || buf[l - 1u] == '\r')) { buf[--l] = '\0'; }
    return true;
}

static void nat_print_help(void) {
    printf(
        "ZEUS Native Debugger Commands:\n"
        "  c, continue             Continue execution\n"
        "  n, next                 Step over source line\n"
        "  s, step                 Step into source line\n"
        "  ni, nexti / si, stepi   Step over / into single instruction\n"
        "  fin, finish             Run until current function returns\n"
        "  b <loc> [if <cond>]     Set breakpoint (func|line|file:line|*0xaddr)\n"
        "  d [id]                  Delete breakpoint\n"
        "  watch <var|*0xaddr>     Set hardware write watchpoint\n"
        "  unwatch <id>            Delete watchpoint\n"
        "  p <expr>                Evaluate & print C expression, var, $reg, or &var\n"
        "  locals                  List locals/params in selected frame\n"
        "  regs                    Display CPU registers\n"
        "  x/<N><x|d|s|b|w|g> <e>  Examine target memory\n"
        "  bt, up, down, frame <N> Stack backtrace & frame navigation\n"
        "  l, list [line]          Show source lines\n"
        "  info b|watch|threads    Inspect breakpoints, watchpoints, threads\n"
        "  thread <id>             Switch active thread\n"
        "  detach / q, quit        Detach or terminate debug session\n");
}

static void nat_print_regs(const NatDbg *d) {
    const DbgRegs *r = &d->ses.regs;
    printf("  pc    = 0x%016" PRIx64 "   sp    = 0x%016" PRIx64 "\n", r->pc, r->sp);
    printf("  fp    = 0x%016" PRIx64 "   lr    = 0x%016" PRIx64 "\n", r->fp, r->lr);
    if (r->arch == DBG_ARCH_X86_64) {
        static const char *const kNames[16] = {
            "rax", "rdx", "rcx", "rbx", "rsi", "rdi", "rbp", "rsp",
            "r8 ", "r9 ", "r10", "r11", "r12", "r13", "r14", "r15"
        };
        for (int i = 0; i < 16; i += 2) {
            printf("  %s   = 0x%016" PRIx64 "   %s   = 0x%016" PRIx64 "\n",
                   kNames[i], r->gpr[i], kNames[i + 1], r->gpr[i + 1]);
        }
    } else {
        for (int i = 0; i < 30; i += 2) {
            printf("  x%-2d   = 0x%016" PRIx64 "   x%-2d   = 0x%016" PRIx64 "\n",
                   i, r->gpr[i], i + 1, r->gpr[i + 1]);
        }
    }
}

static const char *nat_find_bp_if_clause(const char *arg) {
    for (const char *p = arg; *p != '\0'; p++) {
        if (isspace((unsigned char)p[0]) && p[1] == 'i' && p[2] == 'f' &&
            isspace((unsigned char)p[3])) {
            return p;
        }
    }
    return NULL;
}

static NatBp *nat_find_bp_at_pc(NatDbg *d, uint64_t pc) {
    for (size_t i = 0u; i < d->bp_count; i++) {
        if (d->bps[i].enabled && d->bps[i].addr == pc) { return &d->bps[i]; }
    }
    return NULL;
}

/* =========================================================================
 * Main Native Debugger Entry Point
 * ========================================================================= */

int zeus_debug_native_run(const DbgNativeOpts *opts) {
    NatDbg d;
    memset(&d, 0, sizeof(d));
    d.ex_cmds = opts->ex_cmds;
    d.ex_count = opts->ex_count;

    if (opts->exe_path != NULL && opts->exe_path[0] != '\0') {
        d.ses.has_dw = dbg_dwarf_load(&d.ses.dw, opts->exe_path);
    }

    d.ses.target = dbg_target_new(d.ses.has_dw ? d.ses.dw.arch : DBG_ARCH_UNKNOWN);
    if (d.ses.target == NULL) {
        fprintf(stderr, "zeus debug: out of memory\n");
        dbg_dwarf_free(&d.ses.dw);
        return 1;
    }

    char err[256];
    err[0] = '\0';
    bool started = false;
    if (opts->remote_addr != NULL && opts->remote_addr[0] != '\0') {
        started = dbg_target_connect_remote(d.ses.target, opts->remote_addr, err, sizeof(err));
    } else if (opts->attach_pid != 0u) {
        started = dbg_target_attach(d.ses.target, opts->attach_pid, err, sizeof(err));
    } else {
        started = dbg_target_launch(d.ses.target, opts->exe_path,
                                    opts->prog_args, opts->prog_arg_count,
                                    err, sizeof(err));
    }
    if (!started) {
        fprintf(stderr, "zeus debug: native target failed: %s\n", err);
        dbg_target_free(d.ses.target);
        dbg_dwarf_free(&d.ses.dw);
        return 1;
    }

    uint64_t load_base = 0u;
    if (d.ses.has_dw && dbg_target_get_load_base(d.ses.target, opts->exe_path, &load_base)) {
        d.ses.slide = load_base - d.ses.dw.link_base;
    }

    printf("zeus native debugger (%s): %s (pid %" PRIu64 ", slide 0x%" PRIx64 ")\n",
           dbg_target_backend_name(d.ses.target),
           opts->exe_path != NULL ? nat_basename(opts->exe_path) : "<attached>",
           dbg_target_pid(d.ses.target), d.ses.slide);
    if (d.ses.has_dw) {
        printf("Loaded %zu symbols, %zu DWARF functions, %zu line entries.\n",
               d.ses.dw.sym_count, d.ses.dw.func_count, d.ses.dw.line_count);
    }

    int exit_rc = 0;
    if (opts->attach_pid == 0u && opts->remote_addr == NULL) {
        uint64_t main_addr = nat_session_resolve_func_entry(&d.ses, "main");
        if (main_addr != 0u && dbg_target_set_sw_bp(d.ses.target, main_addr)) {
            DbgStopInfo st;
            if (dbg_target_continue(d.ses.target, &st)) {
                (void)dbg_target_clear_sw_bp(d.ses.target, main_addr);
                if (st.kind == DBG_STOP_EXITED) {
                    printf("Program exited with code %d.\n", st.code);
                    exit_rc = st.code;
                    goto cleanup;
                }
            }
        }
    }
    nat_print_stop(&d, "Stopped");

    char line[1024];
    while (dbg_target_is_alive(d.ses.target)) {
        if (!nat_read_cmd(&d, line, sizeof(line))) { break; }
        char *p = line;
        while (isspace((unsigned char)*p)) { p++; }
        if (*p == '\0') {
            if (d.last_cmd[0] == '\0') { continue; }
            (void)snprintf(line, sizeof(line), "%s", d.last_cmd);
            p = line;
        }

        char tok[64];
        size_t ti = 0u;
        while (*p != '\0' && !isspace((unsigned char)*p) && ti + 1u < sizeof(tok)) {
            tok[ti++] = *p++;
        }
        tok[ti] = '\0';
        while (isspace((unsigned char)*p)) { p++; }
        const char *arg = p;

        if (strcmp(tok, "q") == 0 || strcmp(tok, "quit") == 0 || strcmp(tok, "exit") == 0) {
            dbg_target_kill(d.ses.target);
            printf("Debug session terminated.\n");
            break;
        }
        if (strcmp(tok, "detach") == 0) {
            dbg_target_detach(d.ses.target);
            printf("Detached from pid %" PRIu64 ".\n", dbg_target_pid(d.ses.target));
            break;
        }
        if (strcmp(tok, "h") == 0 || strcmp(tok, "help") == 0 || strcmp(tok, "?") == 0) {
            nat_print_help();
            continue;
        }
        if (strcmp(tok, "c") == 0 || strcmp(tok, "continue") == 0 || strcmp(tok, "cont") == 0) {
            (void)snprintf(d.last_cmd, sizeof(d.last_cmd), "c");
            DbgStopInfo st;
            memset(&st, 0, sizeof(st));
            bool cont_ok = false;
            for (int guard = 0; guard < 100000; guard++) {
                cont_ok = dbg_target_continue(d.ses.target, &st);
                if (!cont_ok || st.kind != DBG_STOP_BREAKPOINT) { break; }
                nat_session_unwind(&d.ses);
                NatBp *hit_bp = (d.ses.frame_count > 0u)
                                    ? nat_find_bp_at_pc(&d, d.ses.frames[0].pc)
                                    : NULL;
                if (hit_bp != NULL && hit_bp->cond[0] != '\0') {
                    bool cond_ok = false;
                    if (nat_eval_cond_truthy(&d.ses, 0u, hit_bp->cond, &cond_ok) && !cond_ok) {
                        continue; /* Condition false: silently keep running */
                    }
                }
                if (hit_bp != NULL) { hit_bp->hits++; }
                break;
            }
            if (!cont_ok) {
                printf("Target connection lost.\n");
                break;
            }
            if (st.kind == DBG_STOP_EXITED) {
                printf("Program exited with code %d.\n", st.code);
                exit_rc = st.code;
                break;
            }
            if (st.kind == DBG_STOP_WATCHPOINT) {
                char msg[128];
                (void)snprintf(msg, sizeof(msg), "Hardware watchpoint hit (0x%" PRIx64 ")", st.wp_addr);
                nat_print_stop(&d, msg);
            } else if (st.kind == DBG_STOP_SIGNAL) {
                char msg[128];
                (void)snprintf(msg, sizeof(msg), "Received signal %d", st.code);
                nat_print_stop(&d, msg);
            } else {
                nat_print_stop(&d, "Breakpoint hit");
            }
            continue;
        }
        if (strcmp(tok, "si") == 0 || strcmp(tok, "stepi") == 0) {
            (void)snprintf(d.last_cmd, sizeof(d.last_cmd), "si");
            DbgStopInfo st;
            if (!dbg_target_single_step(d.ses.target, &st) || st.kind == DBG_STOP_EXITED) {
                printf("Program exited with code %d.\n", st.code);
                exit_rc = st.code;
                break;
            }
            nat_print_stop(&d, "Stepped");
            continue;
        }
        if (strcmp(tok, "s") == 0 || strcmp(tok, "step") == 0 ||
            strcmp(tok, "n") == 0 || strcmp(tok, "next") == 0) {
            bool step_over = (tok[0] == 'n');
            (void)snprintf(d.last_cmd, sizeof(d.last_cmd), "%s", step_over ? "n" : "s");
            DbgStopInfo st;
            if (!nat_step_source(&d.ses, step_over, &st) || st.kind == DBG_STOP_EXITED) {
                printf("Program exited with code %d.\n", st.code);
                exit_rc = st.code;
                break;
            }
            nat_print_stop(&d, "Stopped");
            continue;
        }
        if (strcmp(tok, "fin") == 0 || strcmp(tok, "finish") == 0) {
            (void)snprintf(d.last_cmd, sizeof(d.last_cmd), "fin");
            DbgStopInfo st;
            if (!nat_step_out(&d.ses, &st)) {
                printf("Cannot determine return address for current frame.\n");
                continue;
            }
            if (st.kind == DBG_STOP_EXITED) {
                printf("Program exited with code %d.\n", st.code);
                exit_rc = st.code;
                break;
            }
            nat_print_stop(&d, "Returned");
            continue;
        }
        if (strcmp(tok, "b") == 0 || strcmp(tok, "break") == 0) {
            if (arg[0] == '\0') { printf("Usage: b <func|line|file:line|*0xaddr> [if <cond>]\n"); continue; }
            char loc_buf[256];
            char cond_buf[256];
            cond_buf[0] = '\0';
            const char *ifp = nat_find_bp_if_clause(arg);
            if (ifp != NULL) {
                size_t llen = (size_t)(ifp - arg);
                while (llen > 0u && isspace((unsigned char)arg[llen - 1u])) { llen--; }
                if (llen >= sizeof(loc_buf)) { llen = sizeof(loc_buf) - 1u; }
                memcpy(loc_buf, arg, llen);
                loc_buf[llen] = '\0';
                const char *cp = ifp + 3;
                while (isspace((unsigned char)*cp)) { cp++; }
                (void)snprintf(cond_buf, sizeof(cond_buf), "%.255s", cp);
            } else {
                (void)snprintf(loc_buf, sizeof(loc_buf), "%.255s", arg);
            }

            uint64_t bp_addr = 0u;
            char desc[160];
            desc[0] = '\0';
            if (loc_buf[0] == '*') {
                bp_addr = (uint64_t)strtoull(loc_buf + 1, NULL, 0);
                (void)snprintf(desc, sizeof(desc), "*0x%" PRIx64, bp_addr);
            } else if (isdigit((unsigned char)loc_buf[0])) {
                uint32_t ln = (uint32_t)strtoul(loc_buf, NULL, 10);
                const char *cur_f = (d.ses.frame_count > 0u) ? d.ses.frames[d.sel_frame].src_file : NULL;
                uint64_t la = 0u;
                const char *rf = NULL;
                uint32_t rl = 0u;
                if (dbg_dwarf_line_to_addr(&d.ses.dw, cur_f, ln, &la, &rf, &rl)) {
                    bp_addr = nat_to_runtime(&d.ses, la);
                    (void)snprintf(desc, sizeof(desc), "%s:%u", nat_basename(rf), rl);
                }
            } else if (strchr(loc_buf, ':') != NULL) {
                const char *col = strrchr(loc_buf, ':');
                char fn[256];
                size_t fl = (size_t)(col - loc_buf);
                if (fl >= sizeof(fn)) { fl = sizeof(fn) - 1u; }
                memcpy(fn, loc_buf, fl);
                fn[fl] = '\0';
                uint32_t ln = (uint32_t)strtoul(col + 1, NULL, 10);
                uint64_t la = 0u;
                const char *rf = NULL;
                uint32_t rl = 0u;
                if (dbg_dwarf_line_to_addr(&d.ses.dw, fn, ln, &la, &rf, &rl)) {
                    bp_addr = nat_to_runtime(&d.ses, la);
                    (void)snprintf(desc, sizeof(desc), "%s:%u", nat_basename(rf), rl);
                }
            } else {
                bp_addr = nat_session_resolve_func_entry(&d.ses, loc_buf);
                (void)snprintf(desc, sizeof(desc), "%.157s()", loc_buf);
            }
            if (bp_addr == 0u) {
                printf("Cannot resolve breakpoint location '%s'.\n", loc_buf);
                continue;
            }
            if (d.bp_count >= 128u || !dbg_target_set_sw_bp(d.ses.target, bp_addr)) {
                printf("Failed to insert breakpoint at 0x%" PRIx64 ".\n", bp_addr);
                continue;
            }
            NatBp *bp = &d.bps[d.bp_count++];
            bp->id = ++d.next_bp_id;
            bp->addr = bp_addr;
            (void)snprintf(bp->desc, sizeof(bp->desc), "%.159s", desc);
            (void)snprintf(bp->cond, sizeof(bp->cond), "%.255s", cond_buf);
            bp->hits = 0u;
            bp->enabled = true;
            if (bp->cond[0] != '\0') {
                printf("Breakpoint %u set at 0x%" PRIx64 " (%s) if %s\n",
                       bp->id, bp->addr, bp->desc, bp->cond);
            } else {
                printf("Breakpoint %u set at 0x%" PRIx64 " (%s)\n",
                       bp->id, bp->addr, bp->desc);
            }
            continue;
        }
        if (strcmp(tok, "d") == 0 || strcmp(tok, "delete") == 0) {
            if (arg[0] == '\0') {
                for (size_t i = 0u; i < d.bp_count; i++) {
                    if (d.bps[i].enabled) {
                        (void)dbg_target_clear_sw_bp(d.ses.target, d.bps[i].addr);
                        d.bps[i].enabled = false;
                    }
                }
                printf("Deleted all breakpoints.\n");
            } else {
                uint32_t id = (uint32_t)strtoul(arg, NULL, 10);
                bool found = false;
                for (size_t i = 0u; i < d.bp_count; i++) {
                    if (d.bps[i].id == id && d.bps[i].enabled) {
                        (void)dbg_target_clear_sw_bp(d.ses.target, d.bps[i].addr);
                        d.bps[i].enabled = false;
                        found = true;
                        printf("Deleted breakpoint %u.\n", id);
                        break;
                    }
                }
                if (!found) { printf("No active breakpoint %u.\n", id); }
            }
            continue;
        }
        if (strcmp(tok, "watch") == 0) {
            if (arg[0] == '\0') { printf("Usage: watch <var|*0xaddr>\n"); continue; }
            uint64_t wa = 0u;
            size_t wsz = 4u;
            if (arg[0] == '*') {
                wa = (uint64_t)strtoull(arg + 1, NULL, 0);
            } else {
                NatVal lv;
                if (!nat_eval_expr(&d.ses, d.sel_frame, arg, &lv) || !lv.is_lvalue) {
                    printf("Cannot resolve '%s'.\n", arg);
                    continue;
                }
                if (lv.in_reg || lv.addr == 0u) {
                    printf("Cannot watch '%s': variable lives in a register (no memory address).\n", arg);
                    continue;
                }
                wa = lv.addr;
                wsz = (size_t)nat_type_size(&d.ses.dw, lv.type);
                if (wsz != 1u && wsz != 2u && wsz != 4u && wsz != 8u) { wsz = 4u; }
            }
            if (d.wp_count >= 16u || !dbg_target_set_hw_wp(d.ses.target, wa, wsz)) {
                printf("Hardware watchpoint unavailable for 0x%" PRIx64 ".\n", wa);
                continue;
            }
            NatWp *wp = &d.wps[d.wp_count++];
            wp->id = ++d.next_wp_id;
            wp->addr = wa;
            wp->size = wsz;
            (void)snprintf(wp->expr, sizeof(wp->expr), "%.127s", arg);
            wp->enabled = true;
            printf("Hardware watchpoint %u set on '%s' (0x%" PRIx64 ", %zu bytes)\n",
                   wp->id, wp->expr, wp->addr, wp->size);
            continue;
        }
        if (strcmp(tok, "unwatch") == 0) {
            uint32_t id = (uint32_t)strtoul(arg, NULL, 10);
            for (size_t i = 0u; i < d.wp_count; i++) {
                if (d.wps[i].id == id && d.wps[i].enabled) {
                    (void)dbg_target_clear_hw_wp(d.ses.target, d.wps[i].addr, d.wps[i].size);
                    d.wps[i].enabled = false;
                    printf("Deleted watchpoint %u.\n", id);
                    break;
                }
            }
            continue;
        }
        if (strcmp(tok, "bt") == 0 || strcmp(tok, "backtrace") == 0 || strcmp(tok, "where") == 0) {
            for (size_t i = 0u; i < d.ses.frame_count; i++) {
                const NatFrame *fr = &d.ses.frames[i];
                const char *mark = (i == d.sel_frame) ? "->" : "  ";
                const char *fn = fr->sym_name != NULL ? fr->sym_name : "<unknown>";
                if (fr->src_file != NULL && fr->src_line > 0u) {
                    printf("%s #%zu 0x%" PRIx64 " in %s() at %s:%u\n",
                           mark, i, fr->pc, fn, nat_basename(fr->src_file), fr->src_line);
                } else {
                    printf("%s #%zu 0x%" PRIx64 " in %s+0x%" PRIx64 "\n",
                           mark, i, fr->pc, fn, fr->sym_off);
                }
            }
            continue;
        }
        if (strcmp(tok, "up") == 0) {
            if (d.sel_frame + 1u < d.ses.frame_count) {
                d.sel_frame++;
                const NatFrame *fr = &d.ses.frames[d.sel_frame];
                printf("#%zu %s() at %s:%u\n", d.sel_frame,
                       fr->sym_name != NULL ? fr->sym_name : "<unknown>",
                       nat_basename(fr->src_file), fr->src_line);
                if (fr->src_file != NULL) { nat_print_source(&d, fr->src_file, fr->src_line, fr->src_line, 2u); }
            } else {
                printf("Already at outermost frame #%zu.\n", d.sel_frame);
            }
            continue;
        }
        if (strcmp(tok, "down") == 0) {
            if (d.sel_frame > 0u) {
                d.sel_frame--;
                const NatFrame *fr = &d.ses.frames[d.sel_frame];
                printf("#%zu %s() at %s:%u\n", d.sel_frame,
                       fr->sym_name != NULL ? fr->sym_name : "<unknown>",
                       nat_basename(fr->src_file), fr->src_line);
                if (fr->src_file != NULL) { nat_print_source(&d, fr->src_file, fr->src_line, fr->src_line, 2u); }
            } else {
                printf("Already at innermost frame #0.\n");
            }
            continue;
        }
        if (strcmp(tok, "frame") == 0 || strcmp(tok, "f") == 0) {
            size_t idx = (size_t)strtoul(arg, NULL, 10);
            if (idx < d.ses.frame_count) {
                d.sel_frame = idx;
                const NatFrame *fr = &d.ses.frames[d.sel_frame];
                printf("#%zu %s() at %s:%u\n", d.sel_frame,
                       fr->sym_name != NULL ? fr->sym_name : "<unknown>",
                       nat_basename(fr->src_file), fr->src_line);
            } else {
                printf("Invalid frame #%zu (valid 0..%zu).\n", idx,
                       d.ses.frame_count > 0u ? d.ses.frame_count - 1u : 0u);
            }
            continue;
        }
        if (strcmp(tok, "l") == 0 || strcmp(tok, "list") == 0) {
            const NatFrame *fr = d.ses.frame_count > 0u ? &d.ses.frames[d.sel_frame] : NULL;
            if (fr != NULL && fr->src_file != NULL) {
                uint32_t center = (arg[0] != '\0') ? (uint32_t)strtoul(arg, NULL, 10) : fr->src_line;
                nat_print_source(&d, fr->src_file, fr->src_line, center, 5u);
            } else {
                printf("  (no source line info for current frame)\n");
            }
            continue;
        }
        if (strcmp(tok, "locals") == 0) {
            const NatFrame *fr = d.ses.frame_count > 0u ? &d.ses.frames[d.sel_frame] : NULL;
            if (fr == NULL || fr->dfunc == NULL || fr->dfunc->var_count == 0u) {
                printf("  (no DWARF locals in frame)\n");
                continue;
            }
            ZeusBuf vbuf;
            zeus_buf_init(&vbuf);
            for (size_t i = 0u; i < fr->dfunc->var_count; i++) {
                const DbgVar *v = &fr->dfunc->vars[i];
                uint64_t va = 0u, rv = 0u;
                bool ir = false;
                char tbuf[64];
                nat_type_label(&d.ses.dw, v->type_off, tbuf, sizeof(tbuf));
                printf("  (%s) %s = ", tbuf, v->name);
                if (nat_session_resolve_var(&d.ses, d.sel_frame, v, &va, &rv, &ir)) {
                    const DbgType *ty = nat_unwrap_type(&d.ses.dw, v->type_off);
                    zeus_buf_clear(&vbuf);
                    nat_format_value(&d.ses, ty, va, ir, rv, 0, &vbuf);
                    printf("%.*s", (int)vbuf.len, vbuf.data != NULL ? (const char *)vbuf.data : "");
                } else {
                    printf("<optimized out>");
                }
                printf("\n");
            }
            zeus_buf_free(&vbuf);
            continue;
        }
        if (strcmp(tok, "p") == 0 || strcmp(tok, "print") == 0) {
            if (arg[0] == '\0') { printf("Usage: p <expr|$reg|&var>\n"); continue; }
            NatVal val;
            if (nat_eval_expr(&d.ses, d.sel_frame, arg, &val)) {
                ZeusBuf vbuf;
                zeus_buf_init(&vbuf);
                char tbuf[64];
                tbuf[0] = '\0';
                nat_format_natval(&d.ses, &val, &vbuf, tbuf, sizeof(tbuf));
                printf("(%s) %.*s\n", tbuf, (int)vbuf.len,
                       vbuf.data != NULL ? (const char *)vbuf.data : "");
                zeus_buf_free(&vbuf);
            } else {
                printf("Cannot evaluate '%s'.\n", arg);
            }
            continue;
        }
        if (strcmp(tok, "regs") == 0) {
            nat_print_regs(&d);
            continue;
        }
        if (strncmp(tok, "x/", 2u) == 0 || strcmp(tok, "x") == 0) {
            size_t count = 4u;
            char fmt = 'x';
            size_t unit = 4u;
            if (tok[1] == '/') {
                const char *fp = tok + 2;
                if (isdigit((unsigned char)*fp)) {
                    count = (size_t)strtoul(fp, (char **)(uintptr_t)&fp, 10);
                }
                while (*fp != '\0') {
                    if (*fp == 'b') { unit = 1u; }
                    else if (*fp == 'h') { unit = 2u; }
                    else if (*fp == 'w') { unit = 4u; }
                    else if (*fp == 'g') { unit = 8u; }
                    else if (*fp == 'x' || *fp == 'd' || *fp == 'u' || *fp == 's') { fmt = *fp; }
                    fp++;
                }
            }
            if (count == 0u || count > 128u) { count = 4u; }
            uint64_t addr = 0u;
            NatVal xv;
            if (nat_eval_expr(&d.ses, d.sel_frame, arg, &xv)) {
                if (xv.is_lvalue && !xv.in_reg) { addr = xv.addr; }
                else { addr = xv.raw_u64; }
            }
            if (addr == 0u) { printf("Usage: x/<N><x|d|s|b|w|g> <0xaddr|$reg|var>\n"); continue; }
            if (fmt == 's') {
                char sbuf[129];
                memset(sbuf, 0, sizeof(sbuf));
                if (dbg_target_read_mem(d.ses.target, addr, sbuf, 128u)) {
                    printf("0x%" PRIx64 ": \"%s\"\n", addr, sbuf);
                } else {
                    printf("Cannot read memory at 0x%" PRIx64 "\n", addr);
                }
                continue;
            }
            size_t total = count * unit;
            uint8_t *mbuf = (uint8_t *)malloc(total);
            if (mbuf != NULL && dbg_target_read_mem(d.ses.target, addr, mbuf, total)) {
                for (size_t i = 0u; i < count; i++) {
                    if (i % 4u == 0u) {
                        if (i > 0u) { printf("\n"); }
                        printf("0x%" PRIx64 ":", addr + i * unit);
                    }
                    uint64_t v = bytes_to_u64(mbuf + i * unit, unit);
                    if (fmt == 'd') { printf(" %" PRId64, sign_extend_u64(v, unit)); }
                    else if (fmt == 'u') { printf(" %" PRIu64, v); }
                    else { printf(" 0x%0*" PRIx64, (int)(unit * 2u), v); }
                }
                printf("\n");
            } else {
                printf("Cannot read memory at 0x%" PRIx64 "\n", addr);
            }
            free(mbuf);
            continue;
        }
        if (strcmp(tok, "info") == 0) {
            if (strcmp(arg, "b") == 0 || strcmp(arg, "break") == 0 || strcmp(arg, "breakpoints") == 0) {
                for (size_t i = 0u; i < d.bp_count; i++) {
                    if (d.bps[i].enabled) {
                        if (d.bps[i].cond[0] != '\0') {
                            printf("  #%u 0x%" PRIx64 " (%s) if %s\n",
                                   d.bps[i].id, d.bps[i].addr, d.bps[i].desc, d.bps[i].cond);
                        } else {
                            printf("  #%u 0x%" PRIx64 " (%s)\n",
                                   d.bps[i].id, d.bps[i].addr, d.bps[i].desc);
                        }
                    }
                }
            } else if (strcmp(arg, "watch") == 0) {
                for (size_t i = 0u; i < d.wp_count; i++) {
                    if (d.wps[i].enabled) {
                        printf("  #%u '%s' at 0x%" PRIx64 " (%zu bytes)\n",
                               d.wps[i].id, d.wps[i].expr, d.wps[i].addr, d.wps[i].size);
                    }
                }
            } else if (strcmp(arg, "regs") == 0 || strcmp(arg, "registers") == 0) {
                nat_print_regs(&d);
            } else if (strcmp(arg, "threads") == 0) {
                uint64_t tids[64];
                size_t nt = dbg_target_list_threads(d.ses.target, tids, 64u);
                uint64_t orig_tid = dbg_target_current_thread(d.ses.target);
                if (orig_tid == 0u && nt > 0u) { orig_tid = tids[0]; }
                for (size_t i = 0u; i < nt; i++) {
                    bool active = (tids[i] == orig_tid);
                    uint64_t pc = 0u;
                    const char *fname = "<unknown>";
                    const char *sfile = NULL;
                    uint32_t sline = 0u;
                    if (dbg_target_select_thread(d.ses.target, tids[i])) {
                        nat_session_unwind(&d.ses);
                        if (d.ses.frame_count > 0u) {
                            pc = d.ses.frames[0].pc;
                            if (d.ses.frames[0].sym_name != NULL) {
                                fname = d.ses.frames[0].sym_name;
                            }
                            sfile = d.ses.frames[0].src_file;
                            sline = d.ses.frames[0].src_line;
                        }
                    }
                    if (sfile != NULL && sline > 0u) {
                        printf("  %c %zu  thread 0x%" PRIx64 "  0x%" PRIx64 "  %s (%s:%u)\n",
                               active ? '*' : ' ', i + 1u, tids[i], pc, fname,
                               nat_basename(sfile), sline);
                    } else {
                        printf("  %c %zu  thread 0x%" PRIx64 "  0x%" PRIx64 "  %s\n",
                               active ? '*' : ' ', i + 1u, tids[i], pc, fname);
                    }
                }
                if (orig_tid != 0u) {
                    (void)dbg_target_select_thread(d.ses.target, orig_tid);
                    nat_session_unwind(&d.ses);
                }
            } else {
                printf("Usage: info b | watch | regs | threads\n");
            }
            continue;
        }
        if (strcmp(tok, "thread") == 0) {
            uint64_t tids[64];
            size_t nt = dbg_target_list_threads(d.ses.target, tids, 64u);
            uint64_t tid = 0u;
            bool is_hex = (arg[0] == '0' && (arg[1] == 'x' || arg[1] == 'X'));
            uint64_t parsed = (uint64_t)strtoull(arg, NULL, 0);
            if (!is_hex && parsed >= 1u && parsed <= (uint64_t)nt) {
                tid = tids[parsed - 1u];
            } else {
                tid = parsed;
            }
            if (tid != 0u && dbg_target_select_thread(d.ses.target, tid)) {
                printf("Switched to thread 0x%" PRIx64 ".\n", tid);
                nat_print_stop(&d, "Thread");
            } else {
                printf("Failed to switch to thread '%s'.\n", arg);
            }
            continue;
        }
        printf("Unknown command '%s'. Type 'help' for commands.\n", tok);
    }

cleanup:
    for (size_t i = 0u; i < d.src_cache_count; i++) {
        free(d.src_cache[i].path);
        for (size_t j = 0u; j < d.src_cache[i].count; j++) { free(d.src_cache[i].lines[j]); }
        free(d.src_cache[i].lines);
    }
    dbg_target_free(d.ses.target);
    dbg_dwarf_free(&d.ses.dw);
    return exit_rc;
}
