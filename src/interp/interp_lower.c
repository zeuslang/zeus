#include "interp/interp.h"

#include <stdlib.h>
#include <string.h>

static bool im_add_sym(ZeusInterpModule *im, const char *name, void *addr,
                       bool is_func, uint32_t func_idx) {
    if (im->sym_count >= im->sym_cap) {
        uint32_t nc = im->sym_cap != 0u ? im->sym_cap * 2u : 64u;
        ZeusInterpSymAddr *ns = (ZeusInterpSymAddr *)zeus_realloc_array(
            im->syms, (size_t)nc, sizeof(ZeusInterpSymAddr));
        if (ns == NULL) { return false; }
        im->syms = ns;
        im->sym_cap = nc;
    }
    ZeusInterpSymAddr *s = &im->syms[im->sym_count++];
    s->name = name;
    s->addr = addr;
    s->is_func = is_func;
    s->func_idx = func_idx;
    return true;
}

static const ZeusInterpSymAddr *im_find_sym(const ZeusInterpModule *im, const char *name) {
    if (name == NULL) { return NULL; }
    for (uint32_t i = 0u; i < im->sym_count; i++) {
        if (im->syms[i].name != NULL && strcmp(im->syms[i].name, name) == 0) {
            return &im->syms[i];
        }
    }
    return NULL;
}

/* Dynamic builder arrays for lowering one function */
typedef struct FnBuild {
    ZeusInterpModule *im;
    const ZeusIrFunc *ir_fn;
    ZeusInterpFunc *bf;
    ZeusInterpHostSymFn host_sym_cb;
    void *host_sym_ud;

    ZeusBcInst *code;
    uint32_t *code_lines;
    uint32_t code_count;
    uint32_t code_cap;
    uint32_t cur_line;
    bool emit_debug;

    uint64_t *const_u64;
    uint32_t const_u64_count;
    uint32_t const_u64_cap;

    void **ptr_pool;
    ZeusInterpPtrRef *ptr_refs;
    uint32_t ptr_pool_count;
    uint32_t ptr_pool_cap;

    uint32_t *aux_u32;
    uint32_t aux_u32_count;
    uint32_t aux_u32_cap;

    ZeusBcCallSite *calls;
    uint32_t call_count;
    uint32_t call_cap;

    uint32_t *call_args;
    uint32_t call_args_count;
    uint32_t call_args_cap;

    ZeusBcSwitchTable *switches;
    uint32_t switch_count;
    uint32_t switch_cap;
} FnBuild;

typedef struct EdgeTramp {
    uint32_t from_bb;
    uint32_t to_bb;
    uint32_t patch_pc;      /* BC_BR or BC_SWITCH patch location */
    uint8_t patch_kind;     /* 0=BR.a, 1=BR.b, 2=SW.default, 3=SW.case */
    uint32_t sw_idx;
    uint32_t sw_case;
} EdgeTramp;

static bool fb_emit(FnBuild *fb, ZeusBcOp op, ZeusIrType ty, uint8_t cmp, uint8_t flags,
                    uint32_t dst, uint32_t a, uint32_t b, uint32_t *out_pc) {
    if (fb->code_count >= fb->code_cap) {
        uint32_t nc = fb->code_cap != 0u ? fb->code_cap * 2u : 64u;
        ZeusBcInst *na = (ZeusBcInst *)zeus_realloc_array(fb->code, (size_t)nc, sizeof(ZeusBcInst));
        if (na == NULL) { return false; }
        fb->code = na;
        if (fb->emit_debug) {
            uint32_t *nl = (uint32_t *)zeus_realloc_array(fb->code_lines, (size_t)nc, sizeof(uint32_t));
            if (nl == NULL) { return false; }
            fb->code_lines = nl;
        }
        fb->code_cap = nc;
    }
    uint32_t pc = fb->code_count++;
    ZeusBcInst *bi = &fb->code[pc];
    bi->op = (uint8_t)op;
    bi->type = (uint8_t)ty;
    bi->cmp = cmp;
    bi->flags = flags;
    bi->dst = dst;
    bi->a = a;
    bi->b = b;
    if (fb->emit_debug && fb->code_lines != NULL) {
        fb->code_lines[pc] = fb->cur_line;
    }
    if (out_pc != NULL) { *out_pc = pc; }
    return true;
}

static bool fb_add_const_u64(FnBuild *fb, uint64_t v, uint32_t *out_idx) {
    for (uint32_t i = 0u; i < fb->const_u64_count; i++) {
        if (fb->const_u64[i] == v) { *out_idx = i; return true; }
    }
    if (fb->const_u64_count >= fb->const_u64_cap) {
        uint32_t nc = fb->const_u64_cap != 0u ? fb->const_u64_cap * 2u : 32u;
        uint64_t *na = (uint64_t *)zeus_realloc_array(fb->const_u64, (size_t)nc, sizeof(uint64_t));
        if (na == NULL) { return false; }
        fb->const_u64 = na;
        fb->const_u64_cap = nc;
    }
    *out_idx = fb->const_u64_count;
    fb->const_u64[fb->const_u64_count++] = v;
    return true;
}

static bool ptr_ref_equal(const ZeusInterpPtrRef *a, const ZeusInterpPtrRef *b) {
    if (a->kind != b->kind || a->target_idx != b->target_idx ||
        a->offset != b->offset || a->addend != b->addend) {
        return false;
    }
    if (a->sym_name == b->sym_name) { return true; }
    if (a->sym_name == NULL || b->sym_name == NULL) { return false; }
    return strcmp(a->sym_name, b->sym_name) == 0;
}

static bool fb_add_ptr(FnBuild *fb, void *p, const ZeusInterpPtrRef *ref, uint32_t *out_idx) {
    for (uint32_t i = 0u; i < fb->ptr_pool_count; i++) {
        if (fb->ptr_pool[i] == p && ptr_ref_equal(&fb->ptr_refs[i], ref)) {
            *out_idx = i;
            return true;
        }
    }
    if (fb->ptr_pool_count >= fb->ptr_pool_cap) {
        uint32_t nc = fb->ptr_pool_cap != 0u ? fb->ptr_pool_cap * 2u : 16u;
        void **na = (void **)zeus_realloc_array(fb->ptr_pool, (size_t)nc, sizeof(void *));
        ZeusInterpPtrRef *nr = (ZeusInterpPtrRef *)zeus_realloc_array(fb->ptr_refs, (size_t)nc, sizeof(ZeusInterpPtrRef));
        if (na == NULL || nr == NULL) {
            if (na != NULL) { fb->ptr_pool = na; }
            if (nr != NULL) { fb->ptr_refs = nr; }
            return false;
        }
        fb->ptr_pool = na;
        fb->ptr_refs = nr;
        fb->ptr_pool_cap = nc;
    }
    *out_idx = fb->ptr_pool_count;
    fb->ptr_pool[fb->ptr_pool_count] = p;
    fb->ptr_refs[fb->ptr_pool_count] = *ref;
    fb->ptr_pool_count++;
    return true;
}

static bool fb_add_aux2(FnBuild *fb, uint32_t v0, uint32_t v1, uint32_t *out_idx) {
    if (fb->aux_u32_count + 2u > fb->aux_u32_cap) {
        uint32_t nc = fb->aux_u32_cap != 0u ? fb->aux_u32_cap * 2u : 32u;
        while (nc < fb->aux_u32_count + 2u) { nc *= 2u; }
        uint32_t *na = (uint32_t *)zeus_realloc_array(fb->aux_u32, (size_t)nc, sizeof(uint32_t));
        if (na == NULL) { return false; }
        fb->aux_u32 = na;
        fb->aux_u32_cap = nc;
    }
    *out_idx = fb->aux_u32_count;
    fb->aux_u32[fb->aux_u32_count++] = v0;
    fb->aux_u32[fb->aux_u32_count++] = v1;
    return true;
}

static bool fb_add_call_args(FnBuild *fb, const uint32_t *args, uint32_t cnt, uint32_t *out_start) {
    if (cnt == 0u) { *out_start = 0u; return true; }
    if (fb->call_args_count + cnt > fb->call_args_cap) {
        uint32_t nc = fb->call_args_cap != 0u ? fb->call_args_cap * 2u : 32u;
        while (nc < fb->call_args_count + cnt) { nc *= 2u; }
        uint32_t *na = (uint32_t *)zeus_realloc_array(fb->call_args, (size_t)nc, sizeof(uint32_t));
        if (na == NULL) { return false; }
        fb->call_args = na;
        fb->call_args_cap = nc;
    }
    *out_start = fb->call_args_count;
    memcpy(fb->call_args + fb->call_args_count, args, (size_t)cnt * sizeof(uint32_t));
    fb->call_args_count += cnt;
    return true;
}

static void *resolve_sym_address(ZeusInterpModule *im, const char *name,
                                 ZeusInterpHostSymFn host_sym_cb, void *host_sym_ud,
                                 ZeusInterpPtrRef *out_ref) {
    ZeusInterpPtrRef ref;
    memset(&ref, 0, sizeof(ref));
    ref.kind = (uint8_t)ZEUS_PTR_NULL;
    if (name == NULL) {
        if (out_ref != NULL) { *out_ref = ref; }
        return NULL;
    }
    const ZeusInterpSymAddr *s = im_find_sym(im, name);
    if (s != NULL) {
        void *a = s->addr;
        uintptr_t ua = (uintptr_t)a;
        if (s->is_func) {
            ref.kind = (uint8_t)ZEUS_PTR_FUNC;
            ref.target_idx = s->func_idx;
        } else if (im->rodata_mem != NULL &&
                   ua >= (uintptr_t)im->rodata_mem &&
                   ua <= (uintptr_t)im->rodata_mem + im->rodata_size) {
            ref.kind = (uint8_t)ZEUS_PTR_RODATA;
            ref.offset = (uint64_t)(ua - (uintptr_t)im->rodata_mem);
        } else if (im->data_mem != NULL &&
                   ua >= (uintptr_t)im->data_mem &&
                   ua <= (uintptr_t)im->data_mem + im->data_size) {
            ref.kind = (uint8_t)ZEUS_PTR_DATA;
            ref.offset = (uint64_t)(ua - (uintptr_t)im->data_mem);
        } else if (im->tls_mem != NULL &&
                   ua >= (uintptr_t)im->tls_mem &&
                   ua <= (uintptr_t)im->tls_mem + im->tls_size) {
            ref.kind = (uint8_t)ZEUS_PTR_TLS;
            ref.offset = (uint64_t)(ua - (uintptr_t)im->tls_mem);
        } else if (im->bb_tags != NULL &&
                   ua >= (uintptr_t)im->bb_tags &&
                   ua < (uintptr_t)im->bb_tags + im->total_bb_tags) {
            ref.kind = (uint8_t)ZEUS_PTR_BB;
            ref.target_idx = (uint32_t)(ua - (uintptr_t)im->bb_tags);
        }
        if (out_ref != NULL) { *out_ref = ref; }
        return a;
    }
    if (host_sym_cb != NULL) {
        void *hp = host_sym_cb(name, host_sym_ud);
        if (hp != NULL) {
            ref.kind = (uint8_t)ZEUS_PTR_EXT;
            ref.sym_name = zeus_arena_strdup(&im->arena, name);
            if (out_ref != NULL) { *out_ref = ref; }
            return hp;
        }
    }
    if ((im->sandbox_flags & (ZEUS_SANDBOX_NO_IO | ZEUS_SANDBOX_NO_DEFAULT_LIBC)) == 0u) {
        void *dp = zeus_interp_ffi_lookup_data_sym(name);
        if (dp != NULL) {
            ref.kind = (uint8_t)ZEUS_PTR_EXT;
            ref.sym_name = zeus_arena_strdup(&im->arena, name);
            if (out_ref != NULL) { *out_ref = ref; }
            return dp;
        }
    }
    /* External function symbol (libc/host_fn): bind to its undefined func tag if present */
    for (uint32_t i = 0u; i < im->func_count; i++) {
        if (im->funcs[i].name != NULL && strcmp(im->funcs[i].name, name) == 0) {
            ref.kind = (uint8_t)ZEUS_PTR_FUNC;
            ref.target_idx = i;
            if (out_ref != NULL) { *out_ref = ref; }
            return &im->fn_tags[i];
        }
    }
    if (out_ref != NULL) { *out_ref = ref; }
    return NULL;
}

typedef struct BcPhiPair {
    uint32_t dst;
    uint32_t src;
    bool is_vec;
    bool done;
} BcPhiPair;

static inline bool is_vec_ir_type(uint8_t ty) {
    return ty >= (uint8_t)IR_V16I8;
}

static inline uint8_t invert_ir_cmp(uint8_t c) {
    switch ((ZeusIrCmp)c) {
        case IR_CMP_EQ:  return (uint8_t)IR_CMP_NE;
        case IR_CMP_NE:  return (uint8_t)IR_CMP_EQ;
        case IR_CMP_SLT: return (uint8_t)IR_CMP_SGE;
        case IR_CMP_SLE: return (uint8_t)IR_CMP_SGT;
        case IR_CMP_SGT: return (uint8_t)IR_CMP_SLE;
        case IR_CMP_SGE: return (uint8_t)IR_CMP_SLT;
        case IR_CMP_ULT: return (uint8_t)IR_CMP_UGE;
        case IR_CMP_ULE: return (uint8_t)IR_CMP_UGT;
        case IR_CMP_UGT: return (uint8_t)IR_CMP_ULE;
        case IR_CMP_UGE: return (uint8_t)IR_CMP_ULT;
        default:         return c;
    }
}

static bool is_coalescable_ir_op(uint8_t op) {
    switch ((ZeusIrOp)op) {
        case IR_ADD: case IR_SUB: case IR_MUL: case IR_UMULH: case IR_SMULH: case IR_SDIV: case IR_UDIV:
        case IR_SREM: case IR_UREM: case IR_AND: case IR_OR: case IR_XOR:
        case IR_SHL: case IR_LSHR: case IR_ASHR: case IR_ROTR:
        case IR_NEG: case IR_NOT: case IR_CLZ: case IR_CTZ: case IR_BSWAP: case IR_POPCNT:
        case IR_FADD: case IR_FSUB: case IR_FMUL: case IR_FDIV: case IR_FNEG:
        case IR_SEXT: case IR_ZEXT: case IR_TRUNC: case IR_FEXT: case IR_FTRUNC:
        case IR_SITOFP: case IR_UITOFP: case IR_FPTOSI: case IR_FPTOUI:
        case IR_PTRTOINT: case IR_INTTOPTR:
        case IR_LOAD: case IR_COPY: case IR_SELECT:
            return true;
        default:
            return false;
    }
}

static bool is_small_i32_const(const ZeusIrFunc *fn, uint32_t id, ZeusIrType ty, int32_t *out_imm) {
    if (id >= fn->inst_count || fn->insts[id].op != IR_CONST_I) { return false; }
    uint64_t u = fn->insts[id].imm_u64;
    if (ty == IR_I32) {
        *out_imm = (int32_t)(uint32_t)u;
        return true;
    }
    int64_t sv = (int64_t)u;
    if (sv >= INT32_MIN && sv <= INT32_MAX) {
        *out_imm = (int32_t)sv;
        return true;
    }
    return false;
}

static bool bb_has_phi_moves_from(const ZeusIrFunc *fn, uint32_t from_bb, uint32_t to_bb,
                                  const uint32_t *reg_map) {
    uint32_t first = fn->blocks[to_bb].first_inst;
    if (first == ZEUS_IR_NONE || fn->insts[first].op != IR_PHI) { return false; }
    for (uint32_t c = first; c != ZEUS_IR_NONE && fn->insts[c].op == IR_PHI;
         c = fn->insts[c].next_inst) {
        const ZeusIrInst *phi = &fn->insts[c];
        for (uint32_t k = 0u; k < phi->arg_count; k += 2u) {
            if (fn->arg_pool[phi->arg_start + k] == from_bb) {
                uint32_t v = fn->arg_pool[phi->arg_start + k + 1u];
                uint32_t rv = (v < fn->inst_count) ? reg_map[v] : v;
                uint32_t rc = reg_map[c];
                if (rv != rc) { return true; }
                break;
            }
        }
    }
    return false;
}

/* Emit parallel PHI edge copies for (from_bb -> to_bb) using scratch_reg for cycle breaking */
static bool emit_phi_edge_copies(FnBuild *fb, uint32_t from_bb, uint32_t to_bb,
                                 uint32_t scratch_reg, const uint32_t *reg_map) {
    const ZeusIrFunc *fn = fb->ir_fn;
    uint32_t first = fn->blocks[to_bb].first_inst;
    if (first == ZEUS_IR_NONE || fn->insts[first].op != IR_PHI) { return true; }

    uint32_t cnt = 0u;
    for (uint32_t c = first; c != ZEUS_IR_NONE && fn->insts[c].op == IR_PHI;
         c = fn->insts[c].next_inst) {
        cnt++;
    }
    if (cnt == 0u) { return true; }

    BcPhiPair stack_pairs[32];
    BcPhiPair *pairs = cnt <= 32u ? stack_pairs : (BcPhiPair *)calloc(cnt, sizeof(BcPhiPair));
    if (pairs == NULL) { return false; }

    uint32_t n = 0u;
    for (uint32_t c = first; c != ZEUS_IR_NONE && fn->insts[c].op == IR_PHI;
         c = fn->insts[c].next_inst) {
        const ZeusIrInst *phi = &fn->insts[c];
        for (uint32_t k = 0u; k < phi->arg_count; k += 2u) {
            if (fn->arg_pool[phi->arg_start + k] == from_bb) {
                uint32_t src = fn->arg_pool[phi->arg_start + k + 1u];
                if (src < fn->inst_count) {
                    uint32_t rdst = reg_map[c];
                    uint32_t rsrc = reg_map[src];
                    if (rsrc != rdst) {
                        pairs[n].dst = rdst;
                        pairs[n].src = rsrc;
                        pairs[n].is_vec = is_vec_ir_type(phi->type);
                        pairs[n].done = false;
                        n++;
                    }
                }
                break;
            }
        }
    }

    bool ok = true;
    for (;;) {
        uint32_t pending = 0u;
        bool progress = false;
        for (uint32_t i = 0u; i < n; i++) {
            if (pairs[i].done) { continue; }
            if (pairs[i].dst == pairs[i].src) {
                pairs[i].done = true;
                progress = true;
                continue;
            }
            pending++;
            bool dst_is_read = false;
            for (uint32_t j = 0u; j < n; j++) {
                if (i != j && !pairs[j].done && pairs[j].src == pairs[i].dst) {
                    dst_is_read = true;
                    break;
                }
            }
            if (!dst_is_read) {
                ZeusBcOp mop = pairs[i].is_vec ? BC_MOV : BC_MOV64;
                if (!fb_emit(fb, mop, IR_VOID, 0u, 0u, pairs[i].dst, pairs[i].src, 0u, NULL)) {
                    ok = false;
                    break;
                }
                pairs[i].done = true;
                progress = true;
            }
        }
        if (!ok || pending == 0u) { break; }
        if (!progress) {
            /* Break cycle using scratch_reg */
            for (uint32_t i = 0u; i < n; i++) {
                if (pairs[i].done) { continue; }
                uint32_t saved = pairs[i].src;
                ZeusBcOp mop = pairs[i].is_vec ? BC_MOV : BC_MOV64;
                if (!fb_emit(fb, mop, IR_VOID, 0u, 0u, scratch_reg, saved, 0u, NULL)) {
                    ok = false;
                    break;
                }
                for (uint32_t j = 0u; j < n; j++) {
                    if (!pairs[j].done && pairs[j].src == saved) {
                        pairs[j].src = scratch_reg;
                    }
                }
                break;
            }
            if (!ok) { break; }
        }
    }

    if (pairs != stack_pairs) { free(pairs); }
    return ok;
}

static inline void rec_ir_use(uint32_t v, uint32_t ninst, uint32_t cur_bb, uint32_t cur_pos,
                              const uint32_t *def_bb, uint32_t *use_cnt,
                              uint32_t *last_use_pos, uint8_t *used_outside) {
    if (v >= ninst) { return; }
    use_cnt[v]++;
    if (def_bb[v] != cur_bb) {
        used_outside[v] = 1u;
    } else if (cur_pos > last_use_pos[v]) {
        last_use_pos[v] = cur_pos;
    }
}

static bool lower_one_func(ZeusInterpModule *im, const ZeusIrFunc *ir_fn, ZeusInterpFunc *bf,
                           ZeusInterpHostSymFn host_sym_cb, void *host_sym_ud,
                           ZeusDiagList *diags) {
    uint32_t ninst = ir_fn->inst_count;
    uint32_t nb = ir_fn->block_count;
    uint32_t scratch_reg = ninst; /* One extra register for PHI cycle breaking */
    bf->reg_count = ninst + 1u;
    bf->bb_count = nb;

    /* 1. Compute fixed stack frame offsets for all IR_ALLOCA instructions */
    uint32_t *alloca_off = NULL;
    if (ninst > 0u) {
        alloca_off = (uint32_t *)calloc(ninst, sizeof(uint32_t));
        if (alloca_off == NULL) { return false; }
    }
    uint64_t frame_sz = 0u;
    uint64_t frame_al = 16u;
    for (uint32_t b = 0u; b < nb; b++) {
        for (uint32_t cur = ir_fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = ir_fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &ir_fn->insts[cur];
            if (ins->op != IR_ALLOCA && ins->op != IR_SRET_PTR) { continue; }
            uint64_t sz = (ins->op == IR_SRET_PTR)
                              ? (ir_fn->ret_abi.size > 0u ? (uint64_t)ir_fn->ret_abi.size : 1u)
                              : (ins->imm_u64 > 0u ? ins->imm_u64 : 1u);
            uint64_t al = (ins->op == IR_SRET_PTR)
                              ? (ir_fn->ret_abi.align > 0u ? (uint64_t)ir_fn->ret_abi.align : 8u)
                              : (ins->a > 0u ? (uint64_t)ins->a : 1u);
            if (al < 8u && sz >= 8u) { al = 8u; }
            if (al > frame_al && al <= 4096u) { frame_al = al; }
            uint64_t aligned = 0u;
            uint64_t next_sz = 0u;
            if (!zeus_align_up_u64(frame_sz, al, &aligned) ||
                !zeus_add_u64(aligned, sz, &next_sz) ||
                next_sz > (uint64_t)UINT32_MAX) {
                free(alloca_off);
                ZeusSourceLoc loc = {ir_fn->name.ptr, 0u, 0u, 0u, 0u};
                zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc, "interpreter stack frame overflow");
                return false;
            }
            alloca_off[cur] = (uint32_t)aligned;
            frame_sz = next_sz;
        }
    }
    uint64_t aligned_frame = 0u;
    if (!zeus_align_up_u64(frame_sz, frame_al, &aligned_frame) || aligned_frame > (uint64_t)UINT32_MAX) {
        free(alloca_off);
        return false;
    }
    bf->frame_size = (uint32_t)aligned_frame;
    bf->frame_align = (uint32_t)frame_al;

    FnBuild fb;
    memset(&fb, 0, sizeof(fb));
    fb.im = im;
    fb.ir_fn = ir_fn;
    fb.bf = bf;
    fb.host_sym_cb = host_sym_cb;
    fb.host_sym_ud = host_sym_ud;
    fb.emit_debug = (ir_fn->inst_lines != NULL || ir_fn->dbg_var_count > 0u);

    uint32_t *bb_pcs = (uint32_t *)calloc(nb > 0u ? nb : 1u, sizeof(uint32_t));
    EdgeTramp *tramps = NULL;
    uint32_t tramp_cnt = 0u, tramp_cap = 0u;
    uint32_t *jmp_fix_pcs = NULL;
    uint32_t *jmp_fix_bbs = NULL;
    uint32_t jmp_fix_cnt = 0u, jmp_fix_cap = 0u;
    uint32_t *br_fix_pcs = NULL;
    uint32_t *br_fix_tbb = NULL;
    uint32_t *br_fix_fbb = NULL;
    uint32_t br_fix_cnt = 0u, br_fix_cap = 0u;
    uint32_t *br1_fix_pcs = NULL;
    uint32_t *br1_fix_bb = NULL;
    uint32_t br1_fix_cnt = 0u, br1_fix_cap = 0u;

    /* 1b. Linear use analysis & provably sound self-loop PHI coalescing */
    uint32_t sz_n = ninst > 0u ? ninst : 1u;
    uint32_t *reg_map = (uint32_t *)malloc((size_t)sz_n * sizeof(uint32_t));
    uint32_t *def_bb = (uint32_t *)calloc(sz_n, sizeof(uint32_t));
    uint32_t *def_pos = (uint32_t *)calloc(sz_n, sizeof(uint32_t));
    uint32_t *use_cnt = (uint32_t *)calloc(sz_n, sizeof(uint32_t));
    uint32_t *last_use_pos = (uint32_t *)calloc(sz_n, sizeof(uint32_t));
    uint32_t *phi_self_uses = (uint32_t *)calloc(sz_n, sizeof(uint32_t));
    uint8_t *used_outside = (uint8_t *)calloc(sz_n, 1u);
    uint8_t *is_phi_in_same_bb = (uint8_t *)calloc(sz_n, 1u);
    uint8_t *is_coalesce_target = (uint8_t *)calloc(sz_n, 1u);
    uint32_t *unfolded_uses = (uint32_t *)calloc(sz_n, sizeof(uint32_t));
    uint32_t sz_b = nb > 0u ? nb : 1u;
    uint32_t *pred_cnt = (uint32_t *)calloc(sz_b, sizeof(uint32_t));
    uint32_t *single_pred = (uint32_t *)calloc(sz_b, sizeof(uint32_t));
    uint32_t *latch_target = (uint32_t *)calloc(sz_b, sizeof(uint32_t));
    uint8_t *is_trivial_latch = (uint8_t *)calloc(sz_b, 1u);
    uint8_t *skip_empty_latch = (uint8_t *)calloc(sz_b, 1u);

    if (bb_pcs == NULL || reg_map == NULL || def_bb == NULL || def_pos == NULL ||
        use_cnt == NULL || last_use_pos == NULL || phi_self_uses == NULL ||
        used_outside == NULL || is_phi_in_same_bb == NULL || is_coalesce_target == NULL ||
        unfolded_uses == NULL || pred_cnt == NULL || single_pred == NULL ||
        latch_target == NULL || is_trivial_latch == NULL || skip_empty_latch == NULL) {
        free(alloca_off);
        free(bb_pcs);
        free(reg_map);
        free(def_bb);
        free(def_pos);
        free(use_cnt);
        free(last_use_pos);
        free(phi_self_uses);
        free(used_outside);
        free(is_phi_in_same_bb);
        free(is_coalesce_target);
        free(unfolded_uses);
        free(pred_cnt);
        free(single_pred);
        free(latch_target);
        free(is_trivial_latch);
        free(skip_empty_latch);
        return false;
    }

    /* Identify trivial single-predecessor empty latch blocks (L: jmp hdr, only pred is hdr) */
    for (uint32_t b = 0u; b < nb; b++) {
        uint32_t last = ir_fn->blocks[b].last_inst;
        if (last == ZEUS_IR_NONE) { continue; }
        const ZeusIrInst *term = &ir_fn->insts[last];
        if (term->op == IR_JMP && term->a < nb) {
            pred_cnt[term->a]++;
            single_pred[term->a] = b;
        } else if (term->op == IR_BR) {
            if (term->b < nb) { pred_cnt[term->b]++; single_pred[term->b] = b; }
            if (term->c < nb) { pred_cnt[term->c]++; single_pred[term->c] = b; }
        } else if (term->op == IR_SWITCH) {
            if (term->b < nb) { pred_cnt[term->b]++; single_pred[term->b] = b; }
            for (uint32_t k = 0u; k < term->arg_count; k++) {
                uint32_t tbb = ir_fn->arg_pool[term->arg_start + k];
                if (tbb < nb) { pred_cnt[tbb]++; single_pred[tbb] = b; }
            }
        }
    }
    for (uint32_t b = 1u; b < nb; b++) {
        uint32_t f = ir_fn->blocks[b].first_inst;
        uint32_t l = ir_fn->blocks[b].last_inst;
        if (f != ZEUS_IR_NONE && f == l && ir_fn->insts[f].op == IR_JMP &&
            ir_fn->blocks[b].addr_sym.ptr == NULL && pred_cnt[b] == 1u) {
            uint32_t hdr = ir_fn->insts[f].a;
            if (hdr < nb && hdr != b && single_pred[b] == hdr) {
                is_trivial_latch[b] = 1u;
                latch_target[b] = hdr;
            }
        }
    }

    for (uint32_t i = 0u; i < ninst; i++) { reg_map[i] = i; }
    bool fn_has_setjmp = false;
    for (uint32_t b = 0u; b < nb; b++) {
        uint32_t pos = 0u;
        for (uint32_t cur = ir_fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = ir_fn->insts[cur].next_inst, pos++) {
            def_bb[cur] = b;
            def_pos[cur] = pos;
        }
    }
    for (uint32_t b = 0u; b < nb; b++) {
        uint32_t pos = 0u;
        for (uint32_t cur = ir_fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = ir_fn->insts[cur].next_inst, pos++) {
            const ZeusIrInst *ins = &ir_fn->insts[cur];
            ZeusIrType ty = (ZeusIrType)ins->type;
            switch ((ZeusIrOp)ins->op) {
                case IR_PHI:
                    for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                        uint32_t pbb = ir_fn->arg_pool[ins->arg_start + k];
                        uint32_t val = ir_fn->arg_pool[ins->arg_start + k + 1u];
                        if (val < ninst) {
                            unfolded_uses[val]++;
                            bool is_self = (pbb == b) ||
                                           (pbb < nb && is_trivial_latch[pbb] != 0u && latch_target[pbb] == b);
                            if (is_self) {
                                if (val != cur) {
                                    phi_self_uses[val]++;
                                    if (ir_fn->insts[val].op == IR_PHI && def_bb[val] == b) {
                                        is_phi_in_same_bb[val] = 1u;
                                    }
                                }
                                use_cnt[val]++;
                                if (def_bb[val] != b) { used_outside[val] = 1u; }
                            } else {
                                rec_ir_use(val, ninst, pbb, UINT32_MAX, def_bb, use_cnt,
                                           last_use_pos, used_outside);
                            }
                        }
                    }
                    break;
                case IR_CALL:
                    if (ins->sym.ptr != NULL &&
                        (strcmp(ins->sym.ptr, "setjmp") == 0 ||
                         strcmp(ins->sym.ptr, "_setjmp") == 0 ||
                         strcmp(ins->sym.ptr, "_setjmpex") == 0 ||
                         strcmp(ins->sym.ptr, "sigsetjmp") == 0)) {
                        fn_has_setjmp = true;
                    }
                    if (ins->sym.ptr == NULL) {
                        rec_ir_use(ins->a, ninst, b, pos, def_bb, use_cnt, last_use_pos, used_outside);
                        if (ins->a < ninst) { unfolded_uses[ins->a]++; }
                    }
                    if (ins->call_ret_ptr != ZEUS_IR_NONE) {
                        rec_ir_use(ins->call_ret_ptr, ninst, b, pos, def_bb, use_cnt, last_use_pos, used_outside);
                        if (ins->call_ret_ptr < ninst) { unfolded_uses[ins->call_ret_ptr]++; }
                    }
                    for (uint32_t k = 0u; k < ins->arg_count; k++) {
                        uint32_t av = ir_fn->arg_pool[ins->arg_start + k];
                        rec_ir_use(av, ninst, b, pos, def_bb, use_cnt, last_use_pos, used_outside);
                        if (av < ninst) { unfolded_uses[av]++; }
                    }
                    break;
                case IR_SELECT:
                case IR_VSELECT:
                case IR_CAS:
                case IR_ATOMIC_CAS16:
                case IR_CPUID:
                    rec_ir_use(ins->a, ninst, b, pos, def_bb, use_cnt, last_use_pos, used_outside);
                    rec_ir_use(ins->b, ninst, b, pos, def_bb, use_cnt, last_use_pos, used_outside);
                    rec_ir_use(ins->c, ninst, b, pos, def_bb, use_cnt, last_use_pos, used_outside);
                    if (ins->a < ninst) { unfolded_uses[ins->a]++; }
                    if (ins->b < ninst) { unfolded_uses[ins->b]++; }
                    if (ins->c < ninst) { unfolded_uses[ins->c]++; }
                    break;
                case IR_ADD:
                case IR_MUL: {
                    rec_ir_use(ins->a, ninst, b, pos, def_bb, use_cnt, last_use_pos, used_outside);
                    rec_ir_use(ins->b, ninst, b, pos, def_bb, use_cnt, last_use_pos, used_outside);
                    int32_t imm = 0;
                    if ((ty == IR_I64 || ty == IR_PTR || ty == IR_I32) &&
                        is_small_i32_const(ir_fn, ins->b, ty, &imm)) {
                        if (ins->a < ninst) { unfolded_uses[ins->a]++; }
                    } else if ((ty == IR_I64 || ty == IR_PTR || ty == IR_I32) &&
                               is_small_i32_const(ir_fn, ins->a, ty, &imm)) {
                        if (ins->b < ninst) { unfolded_uses[ins->b]++; }
                    } else {
                        if (ins->a < ninst) { unfolded_uses[ins->a]++; }
                        if (ins->b < ninst) { unfolded_uses[ins->b]++; }
                    }
                    break;
                }
                case IR_SUB: {
                    rec_ir_use(ins->a, ninst, b, pos, def_bb, use_cnt, last_use_pos, used_outside);
                    rec_ir_use(ins->b, ninst, b, pos, def_bb, use_cnt, last_use_pos, used_outside);
                    int32_t imm = 0;
                    if (ins->a < ninst) { unfolded_uses[ins->a]++; }
                    if (!((ty == IR_I64 || ty == IR_PTR || ty == IR_I32) &&
                          is_small_i32_const(ir_fn, ins->b, ty, &imm) && imm != INT32_MIN)) {
                        if (ins->b < ninst) { unfolded_uses[ins->b]++; }
                    }
                    break;
                }
                case IR_AND:
                case IR_XOR: {
                    rec_ir_use(ins->a, ninst, b, pos, def_bb, use_cnt, last_use_pos, used_outside);
                    rec_ir_use(ins->b, ninst, b, pos, def_bb, use_cnt, last_use_pos, used_outside);
                    int32_t imm = 0;
                    if ((ty == IR_I64 || ty == IR_PTR) && is_small_i32_const(ir_fn, ins->b, ty, &imm)) {
                        if (ins->a < ninst) { unfolded_uses[ins->a]++; }
                    } else if ((ty == IR_I64 || ty == IR_PTR) && is_small_i32_const(ir_fn, ins->a, ty, &imm)) {
                        if (ins->b < ninst) { unfolded_uses[ins->b]++; }
                    } else {
                        if (ins->a < ninst) { unfolded_uses[ins->a]++; }
                        if (ins->b < ninst) { unfolded_uses[ins->b]++; }
                    }
                    break;
                }
                case IR_SHL:
                case IR_LSHR:
                case IR_ASHR:
                    rec_ir_use(ins->a, ninst, b, pos, def_bb, use_cnt, last_use_pos, used_outside);
                    rec_ir_use(ins->b, ninst, b, pos, def_bb, use_cnt, last_use_pos, used_outside);
                    if (ins->a < ninst) { unfolded_uses[ins->a]++; }
                    if (!((ty == IR_I64 || ty == IR_PTR || ty == IR_I32) &&
                          ins->b < ninst && ir_fn->insts[ins->b].op == IR_CONST_I)) {
                        if (ins->b < ninst) { unfolded_uses[ins->b]++; }
                    }
                    break;
                case IR_STORE:
                case IR_ATOMIC_STORE:
                case IR_ATOMIC_LOAD16:
                case IR_ATOMIC_STORE16:
                case IR_VSTORE:
                case IR_SDIV: case IR_UDIV:
                case IR_SREM: case IR_UREM: case IR_UMULH: case IR_SMULH:
                case IR_OR: case IR_ROTR: case IR_CRC32:
                case IR_FADD: case IR_FSUB: case IR_FMUL: case IR_FDIV:
                case IR_ICMP: case IR_FCMP:
                case IR_ATOMIC_RMW:
                case IR_VADD: case IR_VSUB: case IR_VMUL: case IR_VFDIV: case IR_VAND: case IR_VOR:
                case IR_VXOR: case IR_VSMIN: case IR_VSMAX: case IR_VUMIN: case IR_VUMAX:
                case IR_VCMP: case IR_VPACK: case IR_VSMUL_SUM: case IR_VSHUFFLE: case IR_VEXT:
                    rec_ir_use(ins->a, ninst, b, pos, def_bb, use_cnt, last_use_pos, used_outside);
                    rec_ir_use(ins->b, ninst, b, pos, def_bb, use_cnt, last_use_pos, used_outside);
                    if (ins->a < ninst) { unfolded_uses[ins->a]++; }
                    if (ins->b < ninst) { unfolded_uses[ins->b]++; }
                    break;
                case IR_LOAD: case IR_COPY: case IR_NEG: case IR_NOT: case IR_CLZ: case IR_CTZ:
                case IR_BSWAP: case IR_POPCNT: case IR_FNEG:
                case IR_SEXT: case IR_ZEXT: case IR_TRUNC: case IR_FEXT: case IR_FTRUNC:
                case IR_SITOFP: case IR_UITOFP: case IR_FPTOSI: case IR_FPTOUI:
                case IR_PTRTOINT: case IR_INTTOPTR:
                case IR_VA_START: case IR_VA_ARG: case IR_ATOMIC_LOAD: case IR_GS_LOAD: case IR_DYN_ALLOCA:
                case IR_VSPLAT: case IR_VLOAD: case IR_VSADDLP: case IR_VMOVMASK:
                case IR_VBITCAST: case IR_VSHIFT:
                case IR_VREDUCE_ADD: case IR_VREDUCE_AND: case IR_VREDUCE_OR: case IR_VREDUCE_XOR:
                case IR_VREDUCE_SMIN: case IR_VREDUCE_SMAX: case IR_VREDUCE_UMIN: case IR_VREDUCE_UMAX:
                case IR_BR: case IR_SWITCH: case IR_INDIRECT_BR:
                    rec_ir_use(ins->a, ninst, b, pos, def_bb, use_cnt, last_use_pos, used_outside);
                    if (ins->a < ninst) { unfolded_uses[ins->a]++; }
                    break;
                case IR_RET:
                    if (ins->a != ZEUS_IR_NONE) {
                        rec_ir_use(ins->a, ninst, b, pos, def_bb, use_cnt, last_use_pos, used_outside);
                        if (ins->a < ninst) { unfolded_uses[ins->a]++; }
                    }
                    break;
                case IR_ARG: {
                    uint32_t pidx = (uint32_t)ins->imm_u64;
                    if (pidx < ir_fn->param_count && ir_fn->param_abis[pidx].kind != ABI_SCALAR) {
                        rec_ir_use(ins->a, ninst, b, pos, def_bb, use_cnt, last_use_pos, used_outside);
                        if (ins->a < ninst) { unfolded_uses[ins->a]++; }
                    }
                    break;
                }
                default:
                    break;
            }
        }
    }

    if (!fn_has_setjmp) {
        for (uint32_t b = 0u; b < nb; b++) {
            uint32_t first = ir_fn->blocks[b].first_inst;
            uint32_t last = ir_fn->blocks[b].last_inst;
            if (first == ZEUS_IR_NONE || last == ZEUS_IR_NONE || ir_fn->insts[first].op != IR_PHI) {
                continue;
            }
            const ZeusIrInst *term = &ir_fn->insts[last];
            uint32_t back_bb = UINT32_MAX;
            if (term->op == IR_JMP) {
                if (term->a == b) { back_bb = b; }
                else if (term->a < nb && is_trivial_latch[term->a] != 0u && latch_target[term->a] == b) {
                    back_bb = term->a;
                }
            } else if (term->op == IR_BR) {
                if (term->b == b || term->c == b) { back_bb = b; }
                else if (term->b < nb && is_trivial_latch[term->b] != 0u && latch_target[term->b] == b) {
                    back_bb = term->b;
                } else if (term->c < nb && is_trivial_latch[term->c] != 0u && latch_target[term->c] == b) {
                    back_bb = term->c;
                }
            }
            if (back_bb == UINT32_MAX) { continue; }
            for (uint32_t p = first; p != ZEUS_IR_NONE && ir_fn->insts[p].op == IR_PHI;
                 p = ir_fn->insts[p].next_inst) {
                const ZeusIrInst *phi = &ir_fn->insts[p];
                if (is_vec_ir_type(phi->type) || used_outside[p] != 0u ||
                    is_phi_in_same_bb[p] != 0u) {
                    continue;
                }
                uint32_t v = ZEUS_IR_NONE;
                for (uint32_t k = 0u; k < phi->arg_count; k += 2u) {
                    if (ir_fn->arg_pool[phi->arg_start + k] == back_bb) {
                        v = ir_fn->arg_pool[phi->arg_start + k + 1u];
                        break;
                    }
                }
                if (v >= ninst || v == p || def_bb[v] != b) { continue; }
                if (ir_fn->insts[v].type != phi->type) { continue; }
                if (!is_coalescable_ir_op(ir_fn->insts[v].op)) { continue; }
                if (last_use_pos[p] > def_pos[v]) { continue; }
                if (reg_map[v] != v || phi_self_uses[v] != 1u || is_coalesce_target[v] != 0u) {
                    continue;
                }
                reg_map[v] = p;
                is_coalesce_target[p] = 1u;
            }
            /* If back_bb is a trivial empty latch and all PHIs on back_bb->b coalesced, bypass it! */
            if (back_bb != b && !bb_has_phi_moves_from(ir_fn, back_bb, b, reg_map)) {
                skip_empty_latch[back_bb] = 1u;
            }
        }
    }

#define RM(id) ((id) < ninst ? reg_map[(id)] : (id))

    bool ok = true;
    for (uint32_t b = 0u; b < nb && ok; b++) {
        bb_pcs[b] = fb.code_count;
        if (skip_empty_latch[b] != 0u) { continue; }
        uint32_t next_bb = b + 1u;
        while (next_bb < nb && skip_empty_latch[next_bb] != 0u) { next_bb++; }
        uint32_t last_emitted_dbg_line = 0u;
        for (uint32_t cur = ir_fn->blocks[b].first_inst; cur != ZEUS_IR_NONE && ok;
             cur = ir_fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &ir_fn->insts[cur];
            ZeusIrType ty = (ZeusIrType)ins->type;
            uint32_t rdst = RM(cur);
            if (fb.emit_debug) {
                if (ins->op == IR_ALLOCA || ins->op == IR_ARG ||
                    (ins->op == IR_STORE && ins->b < ninst && ir_fn->insts[ins->b].op == IR_ARG)) {
                    fb.cur_line = 0u;
                } else {
                    fb.cur_line = (ir_fn->inst_lines != NULL && cur < ir_fn->inst_count)
                                      ? ir_fn->inst_lines[cur]
                                      : 0u;
                    if (fb.cur_line != 0u && fb.cur_line != last_emitted_dbg_line &&
                        ins->op != IR_NOP && ins->op != IR_PHI) {
                        last_emitted_dbg_line = fb.cur_line;
                        if (!fb_emit(&fb, BC_DEBUG_LINE, IR_VOID, 0u, 0u, 0u, fb.cur_line, 0u, NULL)) {
                            ok = false;
                            break;
                        }
                    }
                }
            }
            switch ((ZeusIrOp)ins->op) {
                case IR_NOP:
                case IR_PHI:
                    break;

                case IR_CONST_I: {
                    if (unfolded_uses[cur] == 0u) { break; }
                    uint32_t ci = 0u;
                    ok = fb_add_const_u64(&fb, ins->imm_u64, &ci) &&
                         fb_emit(&fb, BC_CONST_U64, ty, 0u, 0u, rdst, ci, 0u, NULL);
                    break;
                }

                case IR_CONST_F: {
                    uint64_t fbits = 0u;
                    memcpy(&fbits, &ins->imm_f64, sizeof(fbits));
                    uint32_t ci = 0u;
                    ok = fb_add_const_u64(&fb, fbits, &ci) &&
                         fb_emit(&fb, BC_CONST_F64, ty, 0u, 0u, rdst, ci, 0u, NULL);
                    break;
                }

                case IR_SYM_ADDR:
                case IR_GLOBAL_ADDR:
                case IR_TLS_ADDR: {
                    ZeusInterpPtrRef pref;
                    void *addr = resolve_sym_address(im, ins->sym.ptr, host_sym_cb, host_sym_ud, &pref);
                    uint32_t pi = 0u;
                    ok = fb_add_ptr(&fb, addr, &pref, &pi) &&
                         fb_emit(&fb, BC_ADDR_PTR, IR_PTR, 0u, 0u, rdst, pi, 0u, NULL);
                    break;
                }

                case IR_BLOCK_ADDR: {
                    uint32_t tbb = ins->arg_start;
                    ZeusInterpPtrRef pref;
                    memset(&pref, 0, sizeof(pref));
                    void *addr = NULL;
                    if (tbb < nb && im->bb_tags != NULL) {
                        addr = (void *)&im->bb_tags[bf->bb_tag_base + tbb];
                        pref.kind = (uint8_t)ZEUS_PTR_BB;
                        pref.target_idx = bf->bb_tag_base + tbb;
                    }
                    uint32_t pi = 0u;
                    ok = fb_add_ptr(&fb, addr, &pref, &pi) &&
                         fb_emit(&fb, BC_ADDR_PTR, IR_PTR, 0u, 0u, rdst, pi, 0u, NULL);
                    break;
                }

                case IR_ARG: {
                    uint32_t pidx = (uint32_t)ins->imm_u64;
                    if (pidx < ir_fn->param_count &&
                        ir_fn->param_abis[pidx].kind != ABI_SCALAR) {
                        if (ins->a != ZEUS_IR_NONE) {
                            uint32_t ci = 0u;
                            ok = fb_add_const_u64(&fb, ir_fn->param_abis[pidx].size, &ci) &&
                                 fb_emit(&fb, BC_ARG_AGG, IR_PTR, 0u, 0u, RM(ins->a), pidx, ci, NULL);
                        } else if (ir_fn->param_abis[pidx].kind == ABI_STRUCT_REGS && ty == IR_I64) {
                            /* Scalarized <=16B read-only struct param (word ins->b in 0..1):
                             * load exact remaining bytes from incoming aggregate pointer. */
                            uint32_t word_off = ins->b * 8u;
                            uint32_t sz = ir_fn->param_abis[pidx].size;
                            uint32_t rem = (word_off < sz) ? (sz - word_off) : 0u;
                            if (rem > 8u) { rem = 8u; }
                            if (rem == 0u) {
                                uint32_t c0 = 0u;
                                ok = fb_add_const_u64(&fb, 0u, &c0) &&
                                     fb_emit(&fb, BC_CONST_U64, IR_I64, 0u, 0u, rdst, c0, 0u, NULL);
                            } else {
                                uint32_t r_ptr = bf->reg_count++;
                                ok = fb_emit(&fb, BC_ARG_SCALAR, IR_PTR, 0u, 0u, r_ptr, pidx, 0u, NULL);
                                if (ok && word_off > 0u) {
                                    uint32_t r_off = bf->reg_count++;
                                    uint32_t c_off = 0u;
                                    ok = fb_add_const_u64(&fb, word_off, &c_off) &&
                                         fb_emit(&fb, BC_CONST_U64, IR_I64, 0u, 0u, r_off, c_off, 0u, NULL) &&
                                         fb_emit(&fb, BC_ADD, IR_PTR, 0u, 0u, r_ptr, r_ptr, r_off, NULL);
                                }
                                if (ok) {
                                    if (rem == 8u) {
                                        ok = fb_emit(&fb, BC_LOAD64, IR_I64, 0u, 0u, rdst, r_ptr, 0u, NULL);
                                    } else if (rem == 4u) {
                                        ok = fb_emit(&fb, BC_LOAD32, IR_I32, 0u, 0u, rdst, r_ptr, 0u, NULL);
                                    } else if (rem == 2u) {
                                        ok = fb_emit(&fb, BC_LOAD16, IR_I16, 0u, 0u, rdst, r_ptr, 0u, NULL);
                                    } else if (rem == 1u) {
                                        ok = fb_emit(&fb, BC_LOAD8, IR_I8, 0u, 0u, rdst, r_ptr, 0u, NULL);
                                    } else {
                                        uint32_t r_b = bf->reg_count++;
                                        uint32_t r_sh = bf->reg_count++;
                                        uint32_t r_one = bf->reg_count++;
                                        uint32_t c0 = 0u, c1 = 0u;
                                        ok = fb_add_const_u64(&fb, 0u, &c0) &&
                                             fb_add_const_u64(&fb, 1u, &c1) &&
                                             fb_emit(&fb, BC_CONST_U64, IR_I64, 0u, 0u, rdst, c0, 0u, NULL) &&
                                             fb_emit(&fb, BC_CONST_U64, IR_I64, 0u, 0u, r_one, c1, 0u, NULL);
                                        for (uint32_t bi = 0u; bi < rem && ok; bi++) {
                                            uint32_t c_sh = 0u;
                                            ok = fb_emit(&fb, BC_LOAD8, IR_I8, 0u, 0u, r_b, r_ptr, 0u, NULL);
                                            if (ok && bi > 0u) {
                                                ok = fb_add_const_u64(&fb, (uint64_t)(bi * 8u), &c_sh) &&
                                                     fb_emit(&fb, BC_CONST_U64, IR_I64, 0u, 0u, r_sh, c_sh, 0u, NULL) &&
                                                     fb_emit(&fb, BC_SHL, IR_I64, 0u, 0u, r_b, r_b, r_sh, NULL);
                                            }
                                            if (ok) {
                                                ok = fb_emit(&fb, BC_OR, IR_I64, 0u, 0u, rdst, rdst, r_b, NULL);
                                            }
                                            if (ok && bi + 1u < rem) {
                                                ok = fb_emit(&fb, BC_ADD, IR_PTR, 0u, 0u, r_ptr, r_ptr, r_one, NULL);
                                            }
                                        }
                                    }
                                }
                            }
                        } else {
                            /* Read-only ABI_STRUCT_INDIRECT param: incoming arg already IS the pointer. */
                            ok = fb_emit(&fb, BC_ARG_SCALAR, ty, 0u, 0u, rdst, pidx, 0u, NULL);
                        }
                    } else {
                        ok = fb_emit(&fb, BC_ARG_SCALAR, ty, 0u, 0u, rdst, pidx, 0u, NULL);
                    }
                    break;
                }

                case IR_ALLOCA:
                case IR_SRET_PTR:
                    ok = fb_emit(&fb, BC_ALLOCA, IR_PTR, 0u, 0u, rdst, alloca_off[cur], 0u, NULL);
                    break;

                case IR_DYN_ALLOCA:
                    ok = fb_emit(&fb, BC_DYN_ALLOCA, IR_PTR, 0u, 0u, rdst, RM(ins->a), 0u, NULL);
                    break;

                case IR_FRAME_ADDR:
                    ok = fb_emit(&fb, BC_FRAME_ADDR, IR_PTR, 0u, 0u, rdst, 0u, 0u, NULL);
                    break;

                case IR_LOAD: {
                    ZeusBcOp lop = BC_LOAD;
                    if (ty == IR_I8) { lop = BC_LOAD8; }
                    else if (ty == IR_I16) { lop = BC_LOAD16; }
                    else if (ty == IR_I32) { lop = BC_LOAD32; }
                    else if (ty == IR_I64) { lop = BC_LOAD64; }
                    else if (ty == IR_PTR) { lop = BC_LOAD_PTR; }
                    ok = fb_emit(&fb, lop, ty, 0u, ins->is_volatile ? 1u : 0u,
                                 rdst, RM(ins->a), 0u, NULL);
                    break;
                }

                case IR_STORE: {
                    ZeusIrType vty = (ins->b < ninst) ? (ZeusIrType)ir_fn->insts[ins->b].type : IR_I64;
                    ZeusBcOp sop = BC_STORE;
                    if (vty == IR_I8) { sop = BC_STORE8; }
                    else if (vty == IR_I16) { sop = BC_STORE16; }
                    else if (vty == IR_I32) { sop = BC_STORE32; }
                    else if (vty == IR_I64) { sop = BC_STORE64; }
                    else if (vty == IR_PTR) { sop = BC_STORE_PTR; }
                    ok = fb_emit(&fb, sop, vty, 0u, ins->is_volatile ? 1u : 0u,
                                 0u, RM(ins->a), RM(ins->b), NULL);
                    break;
                }

                case IR_COPY:
                    if (rdst != RM(ins->a)) {
                        ok = fb_emit(&fb, is_vec_ir_type((uint8_t)ty) ? BC_MOV : BC_MOV64,
                                     ty, 0u, 0u, rdst, RM(ins->a), 0u, NULL);
                    }
                    break;

                case IR_ADD: {
                    int32_t imm = 0;
                    if (ty == IR_I64 || ty == IR_PTR) {
                        if (is_small_i32_const(ir_fn, ins->b, ty, &imm)) {
                            ok = fb_emit(&fb, BC_ADD64_IMM, ty, 0u, 0u, rdst, RM(ins->a), (uint32_t)imm, NULL);
                        } else if (is_small_i32_const(ir_fn, ins->a, ty, &imm)) {
                            ok = fb_emit(&fb, BC_ADD64_IMM, ty, 0u, 0u, rdst, RM(ins->b), (uint32_t)imm, NULL);
                        } else {
                            ok = fb_emit(&fb, BC_ADD64, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL);
                        }
                    } else if (ty == IR_I32) {
                        if (is_small_i32_const(ir_fn, ins->b, ty, &imm)) {
                            ok = fb_emit(&fb, BC_ADD32_IMM, ty, 0u, 0u, rdst, RM(ins->a), (uint32_t)imm, NULL);
                        } else if (is_small_i32_const(ir_fn, ins->a, ty, &imm)) {
                            ok = fb_emit(&fb, BC_ADD32_IMM, ty, 0u, 0u, rdst, RM(ins->b), (uint32_t)imm, NULL);
                        } else {
                            ok = fb_emit(&fb, BC_ADD32, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL);
                        }
                    } else {
                        ok = fb_emit(&fb, BC_ADD, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL);
                    }
                    break;
                }
                case IR_SUB: {
                    int32_t imm = 0;
                    if (ty == IR_I64 || ty == IR_PTR) {
                        if (is_small_i32_const(ir_fn, ins->b, ty, &imm) && imm != INT32_MIN) {
                            ok = fb_emit(&fb, BC_ADD64_IMM, ty, 0u, 0u, rdst, RM(ins->a), (uint32_t)(-imm), NULL);
                        } else {
                            ok = fb_emit(&fb, BC_SUB64, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL);
                        }
                    } else if (ty == IR_I32) {
                        if (is_small_i32_const(ir_fn, ins->b, ty, &imm) && imm != INT32_MIN) {
                            ok = fb_emit(&fb, BC_ADD32_IMM, ty, 0u, 0u, rdst, RM(ins->a), (uint32_t)(-imm), NULL);
                        } else {
                            ok = fb_emit(&fb, BC_SUB32, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL);
                        }
                    } else {
                        ok = fb_emit(&fb, BC_SUB, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL);
                    }
                    break;
                }
                case IR_MUL: {
                    int32_t imm = 0;
                    if (ty == IR_I64 || ty == IR_PTR) {
                        if (is_small_i32_const(ir_fn, ins->b, ty, &imm)) {
                            ok = fb_emit(&fb, BC_MUL64_IMM, ty, 0u, 0u, rdst, RM(ins->a), (uint32_t)imm, NULL);
                        } else if (is_small_i32_const(ir_fn, ins->a, ty, &imm)) {
                            ok = fb_emit(&fb, BC_MUL64_IMM, ty, 0u, 0u, rdst, RM(ins->b), (uint32_t)imm, NULL);
                        } else {
                            ok = fb_emit(&fb, BC_MUL64, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL);
                        }
                    } else if (ty == IR_I32) {
                        if (is_small_i32_const(ir_fn, ins->b, ty, &imm)) {
                            ok = fb_emit(&fb, BC_MUL32_IMM, ty, 0u, 0u, rdst, RM(ins->a), (uint32_t)imm, NULL);
                        } else if (is_small_i32_const(ir_fn, ins->a, ty, &imm)) {
                            ok = fb_emit(&fb, BC_MUL32_IMM, ty, 0u, 0u, rdst, RM(ins->b), (uint32_t)imm, NULL);
                        } else {
                            ok = fb_emit(&fb, BC_MUL32, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL);
                        }
                    } else {
                        ok = fb_emit(&fb, BC_MUL, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL);
                    }
                    break;
                }
                case IR_UMULH:
                    ok = fb_emit(&fb, BC_UMULH64, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL);
                    break;
                case IR_SMULH:
                    ok = fb_emit(&fb, BC_SMULH64, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL);
                    break;
                case IR_SDIV: ok = fb_emit(&fb, BC_SDIV, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL); break;
                case IR_UDIV: ok = fb_emit(&fb, BC_UDIV, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL); break;
                case IR_SREM: ok = fb_emit(&fb, BC_SREM, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL); break;
                case IR_UREM: ok = fb_emit(&fb, BC_UREM, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL); break;
                case IR_AND: {
                    int32_t imm = 0;
                    if (ty == IR_I64 || ty == IR_PTR) {
                        if (is_small_i32_const(ir_fn, ins->b, ty, &imm)) {
                            ok = fb_emit(&fb, BC_AND64_IMM, ty, 0u, 0u, rdst, RM(ins->a), (uint32_t)imm, NULL);
                        } else if (is_small_i32_const(ir_fn, ins->a, ty, &imm)) {
                            ok = fb_emit(&fb, BC_AND64_IMM, ty, 0u, 0u, rdst, RM(ins->b), (uint32_t)imm, NULL);
                        } else {
                            ok = fb_emit(&fb, BC_AND64, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL);
                        }
                    } else if (ty == IR_I32) {
                        ok = fb_emit(&fb, BC_AND32, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL);
                    } else {
                        ok = fb_emit(&fb, BC_AND, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL);
                    }
                    break;
                }
                case IR_OR:
                    ok = fb_emit(&fb, (ty == IR_I64 || ty == IR_PTR) ? BC_OR64 : (ty == IR_I32 ? BC_OR32 : BC_OR),
                                 ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL);
                    break;
                case IR_XOR: {
                    int32_t imm = 0;
                    if (ty == IR_I64 || ty == IR_PTR) {
                        if (is_small_i32_const(ir_fn, ins->b, ty, &imm)) {
                            ok = fb_emit(&fb, BC_XOR64_IMM, ty, 0u, 0u, rdst, RM(ins->a), (uint32_t)imm, NULL);
                        } else if (is_small_i32_const(ir_fn, ins->a, ty, &imm)) {
                            ok = fb_emit(&fb, BC_XOR64_IMM, ty, 0u, 0u, rdst, RM(ins->b), (uint32_t)imm, NULL);
                        } else {
                            ok = fb_emit(&fb, BC_XOR64, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL);
                        }
                    } else if (ty == IR_I32) {
                        ok = fb_emit(&fb, BC_XOR32, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL);
                    } else {
                        ok = fb_emit(&fb, BC_XOR, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL);
                    }
                    break;
                }
                case IR_SHL:
                    if (ty == IR_I64 || ty == IR_PTR) {
                        if (ins->b < ninst && ir_fn->insts[ins->b].op == IR_CONST_I) {
                            ok = fb_emit(&fb, BC_SHL64_IMM, ty, 0u, 0u, rdst, RM(ins->a),
                                         (uint32_t)(ir_fn->insts[ins->b].imm_u64 & 63u), NULL);
                        } else {
                            ok = fb_emit(&fb, BC_SHL64, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL);
                        }
                    } else if (ty == IR_I32) {
                        if (ins->b < ninst && ir_fn->insts[ins->b].op == IR_CONST_I) {
                            ok = fb_emit(&fb, BC_SHL32_IMM, ty, 0u, 0u, rdst, RM(ins->a),
                                         (uint32_t)(ir_fn->insts[ins->b].imm_u64 & 31u), NULL);
                        } else {
                            ok = fb_emit(&fb, BC_SHL32, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL);
                        }
                    } else {
                        ok = fb_emit(&fb, BC_SHL, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL);
                    }
                    break;
                case IR_LSHR:
                    if (ty == IR_I64 || ty == IR_PTR) {
                        if (ins->b < ninst && ir_fn->insts[ins->b].op == IR_CONST_I) {
                            ok = fb_emit(&fb, BC_LSHR64_IMM, ty, 0u, 0u, rdst, RM(ins->a),
                                         (uint32_t)(ir_fn->insts[ins->b].imm_u64 & 63u), NULL);
                        } else {
                            ok = fb_emit(&fb, BC_LSHR64, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL);
                        }
                    } else if (ty == IR_I32) {
                        if (ins->b < ninst && ir_fn->insts[ins->b].op == IR_CONST_I) {
                            ok = fb_emit(&fb, BC_LSHR32_IMM, ty, 0u, 0u, rdst, RM(ins->a),
                                         (uint32_t)(ir_fn->insts[ins->b].imm_u64 & 31u), NULL);
                        } else {
                            ok = fb_emit(&fb, BC_LSHR32, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL);
                        }
                    } else {
                        ok = fb_emit(&fb, BC_LSHR, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL);
                    }
                    break;
                case IR_ASHR:
                    if (ty == IR_I64 || ty == IR_PTR) {
                        if (ins->b < ninst && ir_fn->insts[ins->b].op == IR_CONST_I) {
                            ok = fb_emit(&fb, BC_ASHR64_IMM, ty, 0u, 0u, rdst, RM(ins->a),
                                         (uint32_t)(ir_fn->insts[ins->b].imm_u64 & 63u), NULL);
                        } else {
                            ok = fb_emit(&fb, BC_ASHR64, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL);
                        }
                    } else if (ty == IR_I32) {
                        if (ins->b < ninst && ir_fn->insts[ins->b].op == IR_CONST_I) {
                            ok = fb_emit(&fb, BC_ASHR32_IMM, ty, 0u, 0u, rdst, RM(ins->a),
                                         (uint32_t)(ir_fn->insts[ins->b].imm_u64 & 31u), NULL);
                        } else {
                            ok = fb_emit(&fb, BC_ASHR32, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL);
                        }
                    } else {
                        ok = fb_emit(&fb, BC_ASHR, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL);
                    }
                    break;
                case IR_ROTR: ok = fb_emit(&fb, BC_ROTR, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL); break;
                case IR_NEG:  ok = fb_emit(&fb, BC_NEG,  ty, 0u, 0u, rdst, RM(ins->a), 0u, NULL); break;
                case IR_NOT:  ok = fb_emit(&fb, BC_NOT,  ty, 0u, 0u, rdst, RM(ins->a), 0u, NULL); break;
                case IR_CLZ: {
                    uint8_t sty = (ins->a < ninst) ? ir_fn->insts[ins->a].type : (uint8_t)IR_I32;
                    ok = fb_emit(&fb, BC_CLZ, ty, 0u, sty, rdst, RM(ins->a), 0u, NULL);
                    break;
                }
                case IR_CTZ: {
                    uint8_t sty = (ins->a < ninst) ? ir_fn->insts[ins->a].type : (uint8_t)IR_I32;
                    ok = fb_emit(&fb, BC_CTZ, ty, 0u, sty, rdst, RM(ins->a), 0u, NULL);
                    break;
                }
                case IR_BSWAP:
                    ok = fb_emit(&fb, BC_BSWAP, ty, 0u, 0u, rdst, RM(ins->a), 0u, NULL);
                    break;
                case IR_POPCNT: {
                    uint8_t sty = (ins->a < ninst) ? ir_fn->insts[ins->a].type : (uint8_t)IR_I32;
                    ok = fb_emit(&fb, BC_POPCNT, ty, 0u, sty, rdst, RM(ins->a), 0u, NULL);
                    break;
                }

                case IR_FADD: ok = fb_emit(&fb, BC_FADD, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL); break;
                case IR_FSUB: ok = fb_emit(&fb, BC_FSUB, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL); break;
                case IR_FMUL: ok = fb_emit(&fb, BC_FMUL, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL); break;
                case IR_FDIV: ok = fb_emit(&fb, BC_FDIV, ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL); break;
                case IR_FNEG: ok = fb_emit(&fb, BC_FNEG, ty, 0u, 0u, rdst, RM(ins->a), 0u, NULL); break;

                case IR_ICMP: {
                    ZeusIrType op_ty = (ins->a < ninst) ? (ZeusIrType)ir_fn->insts[ins->a].type : IR_I64;
                    ok = fb_emit(&fb, BC_ICMP, op_ty, ins->cmp, 0u, rdst, RM(ins->a), RM(ins->b), NULL);
                    break;
                }
                case IR_FCMP: {
                    ZeusIrType op_ty = (ins->a < ninst) ? (ZeusIrType)ir_fn->insts[ins->a].type : IR_F64;
                    ok = fb_emit(&fb, BC_FCMP, op_ty, ins->cmp, 0u, rdst, RM(ins->a), RM(ins->b), NULL);
                    break;
                }

                case IR_SEXT:
                case IR_ZEXT:
                case IR_TRUNC:
                case IR_FEXT:
                case IR_FTRUNC:
                case IR_SITOFP:
                case IR_UITOFP:
                case IR_FPTOSI:
                case IR_FPTOUI:
                case IR_PTRTOINT:
                case IR_INTTOPTR: {
                    uint8_t sty = (ins->a < ninst) ? ir_fn->insts[ins->a].type : (uint8_t)IR_I64;
                    ZeusBcOp bop = BC_NOP;
                    switch ((ZeusIrOp)ins->op) {
                        case IR_SEXT:     bop = BC_SEXT; break;
                        case IR_ZEXT:     bop = BC_ZEXT; break;
                        case IR_TRUNC:    bop = BC_TRUNC; break;
                        case IR_FEXT:     bop = BC_FEXT; break;
                        case IR_FTRUNC:   bop = BC_FTRUNC; break;
                        case IR_SITOFP:   bop = BC_SITOFP; break;
                        case IR_UITOFP:   bop = BC_UITOFP; break;
                        case IR_FPTOSI:   bop = BC_FPTOSI; break;
                        case IR_FPTOUI:   bop = BC_FPTOUI; break;
                        case IR_PTRTOINT: bop = BC_PTRTOINT; break;
                        case IR_INTTOPTR: bop = BC_INTTOPTR; break;
                        default: break;
                    }
                    ok = fb_emit(&fb, bop, ty, 0u, sty, rdst, RM(ins->a), 0u, NULL);
                    break;
                }

                case IR_SELECT: {
                    uint32_t ax = 0u;
                    ok = fb_add_aux2(&fb, RM(ins->b), RM(ins->c), &ax) &&
                         fb_emit(&fb, BC_SELECT, ty, 0u, 0u, rdst, RM(ins->a), ax, NULL);
                    break;
                }

                case IR_CALL: {
                    if (fb.call_count >= fb.call_cap) {
                        uint32_t nc = fb.call_cap != 0u ? fb.call_cap * 2u : 16u;
                        ZeusBcCallSite *na = (ZeusBcCallSite *)zeus_realloc_array(
                            fb.calls, (size_t)nc, sizeof(ZeusBcCallSite));
                        if (na == NULL) { ok = false; break; }
                        fb.calls = na;
                        fb.call_cap = nc;
                    }
                    uint32_t cs_idx = fb.call_count++;
                    ZeusBcCallSite *cs = &fb.calls[cs_idx];
                    memset(cs, 0, sizeof(*cs));
                    cs->direct_fn_idx = -1;
                    cs->indirect_reg = ZEUS_IR_NONE;
                    cs->ret_ptr_reg = (ins->call_ret_ptr != ZEUS_IR_NONE) ? RM(ins->call_ret_ptr) : ZEUS_IR_NONE;
                    cs->arg_count = ins->arg_count;
                    cs->ret_type = ty;
                    if (ins->call != NULL) {
                        cs->fixed_arg_count = ins->call->fixed_arg_count;
                        cs->is_variadic = ins->call->is_variadic;
                        cs->ret_abi = ins->call->ret_abi;
                        if (ins->arg_count > 0u && ins->call->arg_abis != NULL) {
                            cs->arg_abis = ZEUS_ARENA_NEW_ARRAY(&im->arena, ZeusAbiType, ins->arg_count);
                            if (cs->arg_abis == NULL) { ok = false; break; }
                            memcpy(cs->arg_abis, ins->call->arg_abis,
                                   (size_t)ins->arg_count * sizeof(ZeusAbiType));
                        }
                    } else {
                        cs->fixed_arg_count = ins->arg_count;
                        cs->ret_abi.kind = ABI_SCALAR;
                        cs->ret_abi.scalar_ty = (uint8_t)ty;
                    }
                    if (ins->sym.ptr != NULL) {
                        cs->sym_name = zeus_arena_strdup(&im->arena, ins->sym.ptr);
                        if (cs->sym_name == NULL) { ok = false; break; }
                        cs->sym_hash = zeus_interp_fnv1a(cs->sym_name);
                        if (im->ubsan_enabled &&
                            (strcmp(ins->sym.ptr, "__zeus_ubsan_fail") == 0 ||
                             strncmp(ins->sym.ptr, "__zeus_ubsan_fail.", 18u) == 0 ||
                             strncmp(ins->sym.ptr, "__zeus_ubsan_fail__tu", 21u) == 0)) {
                            cs->direct_fn_idx = -1;
                        } else {
                            cs->direct_fn_idx = zeus_interp_find_func(im, ins->sym.ptr);
                        }
                    } else {
                        cs->indirect_reg = RM(ins->a);
                    }
                    uint32_t astart = 0u;
                    if (ins->arg_count > 0u) {
                        uint32_t sargs[16];
                        uint32_t *margs = ins->arg_count <= 16u
                                              ? sargs
                                              : (uint32_t *)malloc((size_t)ins->arg_count * sizeof(uint32_t));
                        if (margs == NULL) { ok = false; break; }
                        for (uint32_t k = 0u; k < ins->arg_count; k++) {
                            margs[k] = RM(ir_fn->arg_pool[ins->arg_start + k]);
                        }
                        ok = fb_add_call_args(&fb, margs, ins->arg_count, &astart);
                        if (margs != sargs) { free(margs); }
                    }
                    cs->arg_start = astart;
                    if (ok) {
                        ok = fb_emit(&fb, BC_CALL, ty, 0u, 0u, rdst, cs_idx, 0u, NULL);
                    }
                    break;
                }

                case IR_VA_START:
                    ok = fb_emit(&fb, BC_VA_START, IR_VOID, 0u, 0u, 0u, RM(ins->a), 0u, NULL);
                    break;

                case IR_VA_ARG: {
                    uint32_t ci = 0u;
                    ok = fb_add_const_u64(&fb, ins->imm_u64, &ci) &&
                         fb_emit(&fb, BC_VA_ARG, ty, 0u, 0u, rdst, RM(ins->a), ci, NULL);
                    break;
                }

                case IR_CAS: {
                    uint32_t ax = 0u;
                    ok = fb_add_aux2(&fb, RM(ins->b), RM(ins->c), &ax) &&
                         fb_emit(&fb, BC_CAS, ty, ins->cmp, 0u, rdst, RM(ins->a), ax, NULL);
                    break;
                }
                case IR_ATOMIC_LOAD:
                    ok = fb_emit(&fb, BC_ATOMIC_LOAD, ty, ins->cmp, 0u, rdst, RM(ins->a), 0u, NULL);
                    break;
                case IR_ATOMIC_STORE: {
                    ZeusIrType vty = (ins->b < ninst) ? (ZeusIrType)ir_fn->insts[ins->b].type : IR_I64;
                    ok = fb_emit(&fb, BC_ATOMIC_STORE, vty, ins->cmp, 0u, 0u, RM(ins->a), RM(ins->b), NULL);
                    break;
                }
                case IR_ATOMIC_RMW:
                    ok = fb_emit(&fb, BC_ATOMIC_RMW, ty, ins->cmp, 0u, rdst, RM(ins->a), RM(ins->b), NULL);
                    break;
                case IR_ATOMIC_LOAD16:
                    ok = fb_emit(&fb, BC_ATOMIC_LOAD16, IR_VOID, ins->cmp, 0u, 0u, RM(ins->a), RM(ins->b), NULL);
                    break;
                case IR_ATOMIC_STORE16:
                    ok = fb_emit(&fb, BC_ATOMIC_STORE16, IR_VOID, ins->cmp, 0u, 0u, RM(ins->a), RM(ins->b), NULL);
                    break;
                case IR_ATOMIC_CAS16: {
                    uint32_t ax = 0u;
                    ok = fb_add_aux2(&fb, RM(ins->b), RM(ins->c), &ax) &&
                         fb_emit(&fb, BC_ATOMIC_CAS16, ty, ins->cmp, 0u, rdst, RM(ins->a), ax, NULL);
                    break;
                }
                case IR_FENCE:
                    ok = fb_emit(&fb, BC_FENCE, IR_VOID, ins->cmp, 0u, 0u, 0u, 0u, NULL);
                    break;
                case IR_CPUID: {
                    uint32_t ci = 0u;
                    ok = fb_add_const_u64(&fb, 0u, &ci) &&
                         fb_emit(&fb, BC_CONST_U64, IR_I64, 0u, 0u, scratch_reg, ci, 0u, NULL) &&
                         fb_emit(&fb, BC_VSPLAT, IR_V2I64, 0u, 0u, scratch_reg, scratch_reg, 0u, NULL) &&
                         fb_emit(&fb, BC_VSTORE, IR_VOID, 0u, 0u, scratch_reg, RM(ins->a), ci, NULL);
                    break;
                }
                case IR_GS_LOAD: {
                    uint32_t ci = 0u;
                    ok = fb_add_const_u64(&fb, 0u, &ci) &&
                         fb_emit(&fb, BC_CONST_U64, ty, 0u, 0u, rdst, ci, 0u, NULL);
                    break;
                }

                /* SIMD 128-bit vector ops */
                case IR_VSPLAT:
                    ok = fb_emit(&fb, BC_VSPLAT, ty, 0u, 0u, rdst, RM(ins->a), 0u, NULL);
                    break;
                case IR_VLOAD: {
                    uint32_t ci = 0u;
                    ok = fb_add_const_u64(&fb, ins->imm_u64, &ci) &&
                         fb_emit(&fb, BC_VLOAD, ty, 0u, 0u, rdst, RM(ins->a), ci, NULL);
                    break;
                }
                case IR_VSTORE: {
                    uint32_t ci = 0u;
                    ok = fb_add_const_u64(&fb, ins->imm_u64, &ci) &&
                         fb_emit(&fb, BC_VSTORE, IR_VOID, 0u, 0u, RM(ins->b), RM(ins->a), ci, NULL);
                    break;
                }
                case IR_VADD:         ok = fb_emit(&fb, BC_VADD,         ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL); break;
                case IR_VSUB:         ok = fb_emit(&fb, BC_VSUB,         ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL); break;
                case IR_VMUL:         ok = fb_emit(&fb, BC_VMUL,         ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL); break;
                case IR_VFDIV:        ok = fb_emit(&fb, BC_VFDIV,        ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL); break;
                case IR_VAND:         ok = fb_emit(&fb, BC_VAND,         ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL); break;
                case IR_VOR:          ok = fb_emit(&fb, BC_VOR,          ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL); break;
                case IR_VXOR:         ok = fb_emit(&fb, BC_VXOR,         ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL); break;
                case IR_VSMIN:        ok = fb_emit(&fb, BC_VSMIN,        ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL); break;
                case IR_VSMAX:        ok = fb_emit(&fb, BC_VSMAX,        ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL); break;
                case IR_VUMIN:        ok = fb_emit(&fb, BC_VUMIN,        ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL); break;
                case IR_VUMAX:        ok = fb_emit(&fb, BC_VUMAX,        ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL); break;
                case IR_VCMP: {
                    uint8_t vty = (ins->a < ninst) ? ir_fn->insts[ins->a].type : (uint8_t)IR_V4I32;
                    ok = fb_emit(&fb, BC_VCMP, ty, ins->cmp, vty, rdst, RM(ins->a), RM(ins->b), NULL);
                    break;
                }
                case IR_VSELECT: {
                    uint32_t ax = 0u;
                    ok = fb_add_aux2(&fb, RM(ins->b), RM(ins->c), &ax) &&
                         fb_emit(&fb, BC_VSELECT, ty, 0u, 0u, rdst, RM(ins->a), ax, NULL);
                    break;
                }
                case IR_VMOVMASK: {
                    uint8_t vty = (ins->a < ninst) ? ir_fn->insts[ins->a].type : (uint8_t)IR_V4I32;
                    ok = fb_emit(&fb, BC_VMOVMASK, ty, 0u, vty, rdst, RM(ins->a), 0u, NULL);
                    break;
                }
                case IR_VPACK:        ok = fb_emit(&fb, BC_VPACK,        ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL); break;
                case IR_VSADDLP:      ok = fb_emit(&fb, BC_VSADDLP,      ty, 0u, 0u, rdst, RM(ins->a), 0u, NULL); break;
                case IR_VSMUL_SUM:    ok = fb_emit(&fb, BC_VSMUL_SUM,    ty, 0u, 0u, rdst, RM(ins->a), RM(ins->b), NULL); break;
                case IR_VREDUCE_ADD:
                case IR_VREDUCE_AND:
                case IR_VREDUCE_OR:
                case IR_VREDUCE_XOR:
                case IR_VREDUCE_SMIN:
                case IR_VREDUCE_SMAX:
                case IR_VREDUCE_UMIN:
                case IR_VREDUCE_UMAX: {
                    uint8_t vty = (ins->a < ninst) ? ir_fn->insts[ins->a].type : (uint8_t)IR_V4I32;
                    ZeusBcOp rop = BC_VREDUCE_ADD;
                    if (ins->op == IR_VREDUCE_AND) { rop = BC_VREDUCE_AND; }
                    else if (ins->op == IR_VREDUCE_OR) { rop = BC_VREDUCE_OR; }
                    else if (ins->op == IR_VREDUCE_XOR) { rop = BC_VREDUCE_XOR; }
                    else if (ins->op == IR_VREDUCE_SMIN) { rop = BC_VREDUCE_SMIN; }
                    else if (ins->op == IR_VREDUCE_SMAX) { rop = BC_VREDUCE_SMAX; }
                    else if (ins->op == IR_VREDUCE_UMIN) { rop = BC_VREDUCE_UMIN; }
                    else if (ins->op == IR_VREDUCE_UMAX) { rop = BC_VREDUCE_UMAX; }
                    ok = fb_emit(&fb, rop, ty, 0u, vty, rdst, RM(ins->a), 0u, NULL);
                    break;
                }
                case IR_VBITCAST:
                    ok = fb_emit(&fb, BC_VBITCAST, ty, 0u, 0u, rdst, RM(ins->a), 0u, NULL);
                    break;
                case IR_VSHUFFLE:
                    ok = fb_emit(&fb, BC_VSHUFFLE, ty, ins->cmp, 0u, rdst, RM(ins->a), RM(ins->b), NULL);
                    break;
                case IR_VEXT:
                    ok = fb_emit(&fb, BC_VEXT, ty, 0u, (uint8_t)(ins->imm_u64 & 15u),
                                 rdst, RM(ins->a), RM(ins->b), NULL);
                    break;
                case IR_VSHIFT:
                    ok = fb_emit(&fb, BC_VSHIFT, ty, ins->cmp,
                                 (uint8_t)(ins->imm_u64 > 255u ? 255u : ins->imm_u64),
                                 rdst, RM(ins->a), 0u, NULL);
                    break;
                case IR_CRC32:
                    ok = fb_emit(&fb, BC_CRC32, ty, ins->cmp, 0u,
                                 rdst, RM(ins->a), RM(ins->b), NULL);
                    break;

                /* Terminators */
                case IR_JMP: {
                    uint32_t tbb = ins->a;
                    bool bypassed = (tbb < nb && skip_empty_latch[tbb] != 0u);
                    if (bypassed) {
                        tbb = latch_target[tbb];
                    } else if (!emit_phi_edge_copies(&fb, b, tbb, scratch_reg, reg_map)) {
                        ok = false; break;
                    }
                    if (tbb == next_bb) { break; } /* Fallthrough to next emitted block */
                    uint32_t pc = 0u;
                    if (!fb_emit(&fb, BC_JMP, IR_VOID, 0u, 0u, 0u, 0u, 0u, &pc)) { ok = false; break; }
                    if (jmp_fix_cnt >= jmp_fix_cap) {
                        uint32_t nc = jmp_fix_cap != 0u ? jmp_fix_cap * 2u : 32u;
                        uint32_t *np = (uint32_t *)zeus_realloc_array(jmp_fix_pcs, (size_t)nc, sizeof(uint32_t));
                        uint32_t *nb2 = (uint32_t *)zeus_realloc_array(jmp_fix_bbs, (size_t)nc, sizeof(uint32_t));
                        if (np == NULL || nb2 == NULL) {
                            free(np != NULL ? np : jmp_fix_pcs);
                            free(nb2 != NULL ? nb2 : jmp_fix_bbs);
                            jmp_fix_pcs = NULL; jmp_fix_bbs = NULL;
                            ok = false; break;
                        }
                        jmp_fix_pcs = np; jmp_fix_bbs = nb2; jmp_fix_cap = nc;
                    }
                    jmp_fix_pcs[jmp_fix_cnt] = pc;
                    jmp_fix_bbs[jmp_fix_cnt] = tbb;
                    jmp_fix_cnt++;
                    break;
                }

                case IR_BR: {
                    uint32_t br_tbb = ins->b;
                    uint32_t br_fbb = ins->c;
                    bool t_bypass = (br_tbb < nb && skip_empty_latch[br_tbb] != 0u);
                    bool f_bypass = (br_fbb < nb && skip_empty_latch[br_fbb] != 0u);
                    if (t_bypass) { br_tbb = latch_target[br_tbb]; }
                    if (f_bypass) { br_fbb = latch_target[br_fbb]; }
                    bool t_phi = !t_bypass && bb_has_phi_moves_from(ir_fn, b, br_tbb, reg_map);
                    bool f_phi = !f_bypass && bb_has_phi_moves_from(ir_fn, b, br_fbb, reg_map);

                    /* Fuse single-use BC_ICMP (+ optional in-place loop step) into BC_BR_ICMP / BC_FOR_STEP */
                    if (ins->a < ninst && use_cnt[ins->a] == 1u &&
                        fb.code_count > bb_pcs[b] &&
                        fb.code[fb.code_count - 1u].op == BC_ICMP &&
                        fb.code[fb.code_count - 1u].dst == RM(ins->a)) {
                        ZeusBcInst ic = fb.code[fb.code_count - 1u];
                        ZeusIrType cmp_ty = (ZeusIrType)ic.type;
                        if (cmp_ty == IR_I64 || cmp_ty == IR_PTR || cmp_ty == IR_I32) {
                            bool is32 = (cmp_ty == IR_I32);
                            uint32_t taken_bb = br_tbb;
                            bool taken_phi = t_phi;
                            uint32_t fall_bb = br_fbb;
                            bool fall_bypass = f_bypass;
                            uint8_t eff_cmp = ic.cmp;
                            bool need_fall_jmp = true;
                            if (!f_phi && br_fbb == next_bb) {
                                need_fall_jmp = false;
                            } else if (!t_phi && br_tbb == next_bb) {
                                taken_bb = br_fbb;
                                taken_phi = f_phi;
                                eff_cmp = invert_ir_cmp(ic.cmp);
                                need_fall_jmp = false;
                            }

                            uint32_t br_pc = fb.code_count - 1u;
                            bool fused_for = false;
                            if (fb.code_count >= bb_pcs[b] + 2u) {
                                ZeusBcInst *prev = &fb.code[fb.code_count - 2u];
                                if ((!is32 && prev->op == BC_ADD64_IMM) ||
                                    (is32 && prev->op == BC_ADD32_IMM)) {
                                    int32_t step = (int32_t)prev->b;
                                    if (prev->dst == prev->a && prev->dst == ic.a &&
                                        step >= -128 && step <= 127) {
                                        fb.code_count--;
                                        br_pc = fb.code_count - 1u;
                                        ZeusBcOp fop = is32 ? BC_FOR_STEP32 : BC_FOR_STEP64;
                                        if (eff_cmp == (uint8_t)IR_CMP_SLT) {
                                            fop = is32 ? BC_FOR_SLT32 : BC_FOR_SLT64;
                                        } else if (eff_cmp == (uint8_t)IR_CMP_SLE) {
                                            fop = is32 ? BC_FOR_SLE32 : BC_FOR_SLE64;
                                        }
                                        prev->op = (uint8_t)fop;
                                        prev->type = (uint8_t)cmp_ty;
                                        prev->cmp = eff_cmp;
                                        prev->flags = (uint8_t)(int8_t)step;
                                        prev->dst = 0u;
                                        prev->a = ic.a;
                                        prev->b = ic.b;
                                        fused_for = true;
                                    }
                                }
                            }
                            if (!fused_for) {
                                ZeusBcInst *bi = &fb.code[br_pc];
                                bi->op = (uint8_t)(is32 ? BC_BR_ICMP32 : BC_BR_ICMP64);
                                bi->type = (uint8_t)cmp_ty;
                                bi->cmp = eff_cmp;
                                bi->flags = 0u;
                                bi->dst = 0u;
                                bi->a = ic.a;
                                bi->b = ic.b;
                            }

                            if (taken_phi) {
                                if (tramp_cnt >= tramp_cap) {
                                    uint32_t nc = tramp_cap != 0u ? tramp_cap * 2u : 16u;
                                    EdgeTramp *na = (EdgeTramp *)zeus_realloc_array(tramps, (size_t)nc, sizeof(EdgeTramp));
                                    if (na == NULL) { ok = false; break; }
                                    tramps = na; tramp_cap = nc;
                                }
                                tramps[tramp_cnt].from_bb = b;
                                tramps[tramp_cnt].to_bb = taken_bb;
                                tramps[tramp_cnt].patch_pc = br_pc;
                                tramps[tramp_cnt].patch_kind = 4u;
                                tramps[tramp_cnt].sw_idx = 0u;
                                tramps[tramp_cnt].sw_case = 0u;
                                tramp_cnt++;
                            } else {
                                if (br1_fix_cnt >= br1_fix_cap) {
                                    uint32_t nc = br1_fix_cap != 0u ? br1_fix_cap * 2u : 32u;
                                    uint32_t *np = (uint32_t *)zeus_realloc_array(br1_fix_pcs, (size_t)nc, sizeof(uint32_t));
                                    uint32_t *nb2 = (uint32_t *)zeus_realloc_array(br1_fix_bb, (size_t)nc, sizeof(uint32_t));
                                    if (np == NULL || nb2 == NULL) {
                                        free(np != NULL ? np : br1_fix_pcs);
                                        free(nb2 != NULL ? nb2 : br1_fix_bb);
                                        br1_fix_pcs = NULL; br1_fix_bb = NULL;
                                        ok = false; break;
                                    }
                                    br1_fix_pcs = np; br1_fix_bb = nb2; br1_fix_cap = nc;
                                }
                                br1_fix_pcs[br1_fix_cnt] = br_pc;
                                br1_fix_bb[br1_fix_cnt] = taken_bb;
                                br1_fix_cnt++;
                            }

                            if (need_fall_jmp) {
                                if (!fall_bypass && !emit_phi_edge_copies(&fb, b, fall_bb, scratch_reg, reg_map)) {
                                    ok = false; break;
                                }
                                if (fall_bb != next_bb) {
                                    uint32_t jpc = 0u;
                                    if (!fb_emit(&fb, BC_JMP, IR_VOID, 0u, 0u, 0u, 0u, 0u, &jpc)) { ok = false; break; }
                                    if (jmp_fix_cnt >= jmp_fix_cap) {
                                        uint32_t nc = jmp_fix_cap != 0u ? jmp_fix_cap * 2u : 32u;
                                        uint32_t *np = (uint32_t *)zeus_realloc_array(jmp_fix_pcs, (size_t)nc, sizeof(uint32_t));
                                        uint32_t *nb2 = (uint32_t *)zeus_realloc_array(jmp_fix_bbs, (size_t)nc, sizeof(uint32_t));
                                        if (np == NULL || nb2 == NULL) {
                                            free(np != NULL ? np : jmp_fix_pcs);
                                            free(nb2 != NULL ? nb2 : jmp_fix_bbs);
                                            jmp_fix_pcs = NULL; jmp_fix_bbs = NULL;
                                            ok = false; break;
                                        }
                                        jmp_fix_pcs = np; jmp_fix_bbs = nb2; jmp_fix_cap = nc;
                                    }
                                    jmp_fix_pcs[jmp_fix_cnt] = jpc;
                                    jmp_fix_bbs[jmp_fix_cnt] = fall_bb;
                                    jmp_fix_cnt++;
                                }
                            }
                            break;
                        }
                    }

                    uint32_t pc = 0u;
                    ZeusIrType cty = (ins->a < ninst) ? (ZeusIrType)ir_fn->insts[ins->a].type : IR_I32;
                    if (!fb_emit(&fb, BC_BR, cty, 0u, 0u, RM(ins->a), 0u, 0u, &pc)) { ok = false; break; }
                    if (br_fix_cnt >= br_fix_cap) {
                        uint32_t nc = br_fix_cap != 0u ? br_fix_cap * 2u : 32u;
                        uint32_t *np = (uint32_t *)zeus_realloc_array(br_fix_pcs, (size_t)nc, sizeof(uint32_t));
                        uint32_t *nt = (uint32_t *)zeus_realloc_array(br_fix_tbb, (size_t)nc, sizeof(uint32_t));
                        uint32_t *nf = (uint32_t *)zeus_realloc_array(br_fix_fbb, (size_t)nc, sizeof(uint32_t));
                        if (np == NULL || nt == NULL || nf == NULL) {
                            free(np != NULL ? np : br_fix_pcs);
                            free(nt != NULL ? nt : br_fix_tbb);
                            free(nf != NULL ? nf : br_fix_fbb);
                            br_fix_pcs = NULL; br_fix_tbb = NULL; br_fix_fbb = NULL;
                            ok = false; break;
                        }
                        br_fix_pcs = np; br_fix_tbb = nt; br_fix_fbb = nf; br_fix_cap = nc;
                    }
                    br_fix_pcs[br_fix_cnt] = pc;
                    br_fix_tbb[br_fix_cnt] = t_phi ? UINT32_MAX : br_tbb;
                    br_fix_fbb[br_fix_cnt] = f_phi ? UINT32_MAX : br_fbb;
                    br_fix_cnt++;

                    if (t_phi) {
                        if (tramp_cnt >= tramp_cap) {
                            uint32_t nc = tramp_cap != 0u ? tramp_cap * 2u : 16u;
                            EdgeTramp *na = (EdgeTramp *)zeus_realloc_array(tramps, (size_t)nc, sizeof(EdgeTramp));
                            if (na == NULL) { ok = false; break; }
                            tramps = na; tramp_cap = nc;
                        }
                        tramps[tramp_cnt].from_bb = b;
                        tramps[tramp_cnt].to_bb = br_tbb;
                        tramps[tramp_cnt].patch_pc = pc;
                        tramps[tramp_cnt].patch_kind = 0u;
                        tramps[tramp_cnt].sw_idx = 0u;
                        tramps[tramp_cnt].sw_case = 0u;
                        tramp_cnt++;
                    }
                    if (f_phi) {
                        if (tramp_cnt >= tramp_cap) {
                            uint32_t nc = tramp_cap != 0u ? tramp_cap * 2u : 16u;
                            EdgeTramp *na = (EdgeTramp *)zeus_realloc_array(tramps, (size_t)nc, sizeof(EdgeTramp));
                            if (na == NULL) { ok = false; break; }
                            tramps = na; tramp_cap = nc;
                        }
                        tramps[tramp_cnt].from_bb = b;
                        tramps[tramp_cnt].to_bb = br_fbb;
                        tramps[tramp_cnt].patch_pc = pc;
                        tramps[tramp_cnt].patch_kind = 1u;
                        tramps[tramp_cnt].sw_idx = 0u;
                        tramps[tramp_cnt].sw_case = 0u;
                        tramp_cnt++;
                    }
                    break;
                }

                case IR_SWITCH: {
                    if (fb.switch_count >= fb.switch_cap) {
                        uint32_t nc = fb.switch_cap != 0u ? fb.switch_cap * 2u : 8u;
                        ZeusBcSwitchTable *na = (ZeusBcSwitchTable *)zeus_realloc_array(
                            fb.switches, (size_t)nc, sizeof(ZeusBcSwitchTable));
                        if (na == NULL) { ok = false; break; }
                        fb.switches = na; fb.switch_cap = nc;
                    }
                    uint32_t sw_idx = fb.switch_count++;
                    ZeusBcSwitchTable *st = &fb.switches[sw_idx];
                    st->min_val = ins->imm_u64;
                    st->count = ins->arg_count;
                    st->default_pc = ins->b; /* Temporarily stores bb_id; patched below */
                    st->target_pcs = ZEUS_ARENA_NEW_ARRAY(&im->arena, uint32_t,
                                                         ins->arg_count > 0u ? ins->arg_count : 1u);
                    if (st->target_pcs == NULL) { ok = false; break; }
                    if (bb_has_phi_moves_from(ir_fn, b, ins->b, reg_map)) {
                        if (tramp_cnt >= tramp_cap) {
                            uint32_t nc = tramp_cap != 0u ? tramp_cap * 2u : 16u;
                            EdgeTramp *na = (EdgeTramp *)zeus_realloc_array(tramps, (size_t)nc, sizeof(EdgeTramp));
                            if (na == NULL) { ok = false; break; }
                            tramps = na; tramp_cap = nc;
                        }
                        tramps[tramp_cnt].from_bb = b;
                        tramps[tramp_cnt].to_bb = ins->b;
                        tramps[tramp_cnt].patch_pc = 0u;
                        tramps[tramp_cnt].patch_kind = 2u;
                        tramps[tramp_cnt].sw_idx = sw_idx;
                        tramps[tramp_cnt].sw_case = 0u;
                        tramp_cnt++;
                        st->default_pc = UINT32_MAX;
                    }
                    for (uint32_t ci = 0u; ci < ins->arg_count && ok; ci++) {
                        uint32_t tbb = ir_fn->arg_pool[ins->arg_start + ci];
                        if (bb_has_phi_moves_from(ir_fn, b, tbb, reg_map)) {
                            if (tramp_cnt >= tramp_cap) {
                                uint32_t nc = tramp_cap != 0u ? tramp_cap * 2u : 16u;
                                EdgeTramp *na = (EdgeTramp *)zeus_realloc_array(tramps, (size_t)nc, sizeof(EdgeTramp));
                                if (na == NULL) { ok = false; break; }
                                tramps = na; tramp_cap = nc;
                            }
                            tramps[tramp_cnt].from_bb = b;
                            tramps[tramp_cnt].to_bb = tbb;
                            tramps[tramp_cnt].patch_pc = 0u;
                            tramps[tramp_cnt].patch_kind = 3u;
                            tramps[tramp_cnt].sw_idx = sw_idx;
                            tramps[tramp_cnt].sw_case = ci;
                            tramp_cnt++;
                            st->target_pcs[ci] = UINT32_MAX;
                        } else {
                            st->target_pcs[ci] = tbb;
                        }
                    }
                    ZeusIrType vty = (ins->a < ninst) ? (ZeusIrType)ir_fn->insts[ins->a].type : IR_I64;
                    if (ok) {
                        ok = fb_emit(&fb, BC_SWITCH, vty, 0u, 0u, RM(ins->a), sw_idx, 0u, NULL);
                    }
                    break;
                }

                case IR_INDIRECT_BR:
                    ok = fb_emit(&fb, BC_INDIRECT_BR, IR_PTR, 0u, 0u, RM(ins->a), 0u, 0u, NULL);
                    break;

                case IR_RET: {
                    bool has_val = (ins->a != ZEUS_IR_NONE);
                    uint8_t is_agg = (ir_fn->ret_abi.kind != ABI_SCALAR) ? 1u : 0u;
                    ok = fb_emit(&fb, BC_RET, ir_fn->ret_type, 0u, is_agg,
                                 has_val ? 1u : 0u, has_val ? RM(ins->a) : 0u, 0u, NULL);
                    break;
                }

                case IR_TRAP: {
                    uint8_t tcmp = (ins->cmp == 1u && ir_fn->trap_infos != NULL &&
                                    ins->arg_start < ir_fn->trap_info_count)
                                       ? 1u
                                       : 0u;
                    uint32_t tidx = (tcmp == 1u) ? ins->arg_start : 0u;
                    ok = fb_emit(&fb, BC_TRAP, IR_VOID, tcmp, 0u, 0u, tidx, 0u, NULL);
                    break;
                }

                case IR_UNREACHABLE:
                    ok = fb_emit(&fb, BC_UNREACHABLE, IR_VOID, 0u, 0u, 0u, 0u, 0u, NULL);
                    break;

                default:
                    if (diags != NULL) {
                        ZeusSourceLoc loc = {ir_fn->src_filename, ir_fn->src_line, 0u, 0u, 0u};
                        zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                       "bytecode interpreter does not support IR op '%s' in '%s'",
                                       zeus_ir_op_name((ZeusIrOp)ins->op),
                                       ir_fn->name.ptr != NULL ? ir_fn->name.ptr : "");
                    }
                    ok = false;
                    break;
            }
        }
    }

#undef RM

    /* 2. Patch direct JMP/BR/SWITCH targets from bb_id -> pc */
    if (ok) {
        for (uint32_t i = 0u; i < jmp_fix_cnt; i++) {
            fb.code[jmp_fix_pcs[i]].a = bb_pcs[jmp_fix_bbs[i]];
        }
        for (uint32_t i = 0u; i < br_fix_cnt; i++) {
            if (br_fix_tbb[i] != UINT32_MAX) {
                fb.code[br_fix_pcs[i]].a = bb_pcs[br_fix_tbb[i]];
            }
            if (br_fix_fbb[i] != UINT32_MAX) {
                fb.code[br_fix_pcs[i]].b = bb_pcs[br_fix_fbb[i]];
            }
        }
        for (uint32_t i = 0u; i < br1_fix_cnt; i++) {
            fb.code[br1_fix_pcs[i]].dst = bb_pcs[br1_fix_bb[i]];
        }
        for (uint32_t s = 0u; s < fb.switch_count; s++) {
            ZeusBcSwitchTable *st = &fb.switches[s];
            if (st->default_pc != UINT32_MAX) {
                st->default_pc = bb_pcs[st->default_pc];
            }
            for (uint32_t ci = 0u; ci < st->count; ci++) {
                if (st->target_pcs[ci] != UINT32_MAX) {
                    st->target_pcs[ci] = bb_pcs[st->target_pcs[ci]];
                }
            }
        }
        /* 3. Emit PHI edge-copy trampolines and patch their branch/switch slots */
        for (uint32_t t = 0u; t < tramp_cnt && ok; t++) {
            uint32_t tpc = fb.code_count;
            ok = emit_phi_edge_copies(&fb, tramps[t].from_bb, tramps[t].to_bb, scratch_reg, reg_map) &&
                 fb_emit(&fb, BC_JMP, IR_VOID, 0u, 0u, 0u, bb_pcs[tramps[t].to_bb], 0u, NULL);
            if (!ok) { break; }
            if (tramps[t].patch_kind == 0u) {
                fb.code[tramps[t].patch_pc].a = tpc;
            } else if (tramps[t].patch_kind == 1u) {
                fb.code[tramps[t].patch_pc].b = tpc;
            } else if (tramps[t].patch_kind == 2u) {
                fb.switches[tramps[t].sw_idx].default_pc = tpc;
            } else if (tramps[t].patch_kind == 3u) {
                fb.switches[tramps[t].sw_idx].target_pcs[tramps[t].sw_case] = tpc;
            } else {
                fb.code[tramps[t].patch_pc].dst = tpc;
            }
        }
        /* Append guaranteed BC_TRAP sentinel so VM inner loop needs zero bounds checks */
        if (ok) {
            ok = fb_emit(&fb, BC_TRAP, IR_VOID, 0u, 0u, 0u, 0u, 0u, NULL);
        }
    }

    /* 4. Copy finalized tables into module arena */
    if (ok) {
        if (fb.code_count > 0u) {
            bf->code = ZEUS_ARENA_NEW_ARRAY(&im->arena, ZeusBcInst, fb.code_count);
            if (bf->code == NULL) { ok = false; }
            else { memcpy(bf->code, fb.code, (size_t)fb.code_count * sizeof(ZeusBcInst)); }
            if (ok && fb.emit_debug && fb.code_lines != NULL) {
                bf->code_lines = ZEUS_ARENA_NEW_ARRAY(&im->arena, uint32_t, fb.code_count);
                if (bf->code_lines == NULL) { ok = false; }
                else { memcpy(bf->code_lines, fb.code_lines, (size_t)fb.code_count * sizeof(uint32_t)); }
            }
        }
        bf->code_count = fb.code_count;

        if (ok && ir_fn->trap_info_count > 0u && ir_fn->trap_infos != NULL) {
            bf->trap_infos = ZEUS_ARENA_NEW_ARRAY(&im->arena, ZeusBcTrapInfo, ir_fn->trap_info_count);
            if (bf->trap_infos == NULL) {
                ok = false;
            } else {
                for (uint32_t ti = 0u; ti < ir_fn->trap_info_count; ti++) {
                    const ZeusIrTrapInfo *st = &ir_fn->trap_infos[ti];
                    bf->trap_infos[ti].filename =
                        (st->loc.filename != NULL && st->loc.filename[0] != '\0')
                            ? zeus_arena_strdup(&im->arena, st->loc.filename)
                            : NULL;
                    bf->trap_infos[ti].reason =
                        (st->reason != NULL && st->reason[0] != '\0')
                            ? zeus_arena_strdup(&im->arena, st->reason)
                            : NULL;
                    bf->trap_infos[ti].line = st->loc.line;
                    bf->trap_infos[ti].col = st->loc.col;
                }
                bf->trap_info_count = ir_fn->trap_info_count;
            }
        }

        if (ok && ir_fn->dbg_var_count > 0u && ir_fn->dbg_vars != NULL) {
            bf->dbg_vars = ZEUS_ARENA_NEW_ARRAY(&im->arena, ZeusInterpDbgVar, ir_fn->dbg_var_count);
            if (bf->dbg_vars == NULL) {
                ok = false;
            } else {
                uint32_t dvc = 0u;
                for (uint32_t di = 0u; di < ir_fn->dbg_var_count; di++) {
                    const ZeusIrDbgVar *sv = &ir_fn->dbg_vars[di];
                    if (sv->name.ptr == NULL) { continue; }
                    ZeusInterpDbgVar *dv = &bf->dbg_vars[dvc++];
                    dv->name = zeus_arena_strdup(&im->arena, sv->name.ptr);
                    dv->c_type = sv->c_type != NULL ? zeus_interp_clone_type(&im->arena, sv->c_type) : NULL;
                    dv->decl_line = sv->decl_line;
                    dv->frame_off = (sv->alloca_id != ZEUS_IR_NONE && sv->alloca_id < ninst)
                                        ? alloca_off[sv->alloca_id]
                                        : UINT32_MAX;
                    dv->reg_idx = (sv->ssa_val != ZEUS_IR_NONE && sv->ssa_val < ninst)
                                      ? reg_map[sv->ssa_val]
                                      : UINT32_MAX;
                    dv->is_param = sv->is_param;
                }
                bf->dbg_var_count = dvc;
            }
        }

        if (ok && fb.const_u64_count > 0u) {
            bf->const_u64 = ZEUS_ARENA_NEW_ARRAY(&im->arena, uint64_t, fb.const_u64_count);
            if (bf->const_u64 == NULL) { ok = false; }
            else { memcpy(bf->const_u64, fb.const_u64, (size_t)fb.const_u64_count * sizeof(uint64_t)); }
        }
        bf->const_u64_count = fb.const_u64_count;

        if (ok && fb.ptr_pool_count > 0u) {
            bf->ptr_pool = ZEUS_ARENA_NEW_ARRAY(&im->arena, void *, fb.ptr_pool_count);
            bf->ptr_refs = ZEUS_ARENA_NEW_ARRAY(&im->arena, ZeusInterpPtrRef, fb.ptr_pool_count);
            if (bf->ptr_pool == NULL || bf->ptr_refs == NULL) { ok = false; }
            else {
                memcpy(bf->ptr_pool, fb.ptr_pool, (size_t)fb.ptr_pool_count * sizeof(void *));
                memcpy(bf->ptr_refs, fb.ptr_refs, (size_t)fb.ptr_pool_count * sizeof(ZeusInterpPtrRef));
            }
        }
        bf->ptr_pool_count = fb.ptr_pool_count;

        if (ok && fb.aux_u32_count > 0u) {
            bf->aux_u32 = ZEUS_ARENA_NEW_ARRAY(&im->arena, uint32_t, fb.aux_u32_count);
            if (bf->aux_u32 == NULL) { ok = false; }
            else { memcpy(bf->aux_u32, fb.aux_u32, (size_t)fb.aux_u32_count * sizeof(uint32_t)); }
        }
        bf->aux_u32_count = fb.aux_u32_count;

        if (ok && fb.call_count > 0u) {
            bf->calls = ZEUS_ARENA_NEW_ARRAY(&im->arena, ZeusBcCallSite, fb.call_count);
            if (bf->calls == NULL) { ok = false; }
            else { memcpy(bf->calls, fb.calls, (size_t)fb.call_count * sizeof(ZeusBcCallSite)); }
        }
        bf->call_count = fb.call_count;

        if (ok && fb.call_args_count > 0u) {
            bf->call_args = ZEUS_ARENA_NEW_ARRAY(&im->arena, uint32_t, fb.call_args_count);
            if (bf->call_args == NULL) { ok = false; }
            else { memcpy(bf->call_args, fb.call_args, (size_t)fb.call_args_count * sizeof(uint32_t)); }
        }
        bf->call_args_count = fb.call_args_count;

        if (ok && fb.switch_count > 0u) {
            bf->switches = ZEUS_ARENA_NEW_ARRAY(&im->arena, ZeusBcSwitchTable, fb.switch_count);
            if (bf->switches == NULL) { ok = false; }
            else { memcpy(bf->switches, fb.switches, (size_t)fb.switch_count * sizeof(ZeusBcSwitchTable)); }
        }
        bf->switch_count = fb.switch_count;

        if (ok && nb > 0u) {
            bf->bb_pcs = ZEUS_ARENA_NEW_ARRAY(&im->arena, uint32_t, nb);
            if (bf->bb_pcs == NULL) { ok = false; }
            else { memcpy(bf->bb_pcs, bb_pcs, (size_t)nb * sizeof(uint32_t)); }
        }
    }

    free(alloca_off);
    free(bb_pcs);
    free(reg_map);
    free(def_bb);
    free(def_pos);
    free(use_cnt);
    free(last_use_pos);
    free(phi_self_uses);
    free(used_outside);
    free(is_phi_in_same_bb);
    free(is_coalesce_target);
    free(unfolded_uses);
    free(pred_cnt);
    free(single_pred);
    free(latch_target);
    free(is_trivial_latch);
    free(skip_empty_latch);
    free(tramps);
    free(jmp_fix_pcs);
    free(jmp_fix_bbs);
    free(br_fix_pcs);
    free(br_fix_tbb);
    free(br_fix_fbb);
    free(br1_fix_pcs);
    free(br1_fix_bb);
    free(fb.code);
    free(fb.code_lines);
    free(fb.const_u64);
    free(fb.ptr_pool);
    free(fb.ptr_refs);
    free(fb.aux_u32);
    free(fb.calls);
    free(fb.call_args);
    free(fb.switches);
    return ok;
}

typedef struct DataPlacement {
    const ZeusIrData *data;
    uint8_t *base;
    uint64_t off;
    uint8_t sec_kind; /* 0=rodata, 1=data, 2=tls */
} DataPlacement;

bool zeus_interp_lower_module(ZeusInterpModule *im, const ZeusIrModule *ir,
                             ZeusInterpHostSymFn host_sym_cb, void *host_sym_ud,
                             ZeusDiagList *diags) {
    if (im == NULL || ir == NULL) { return false; }
    uint32_t saved_sb = im->sandbox_flags;
    bool saved_safec = im->safec_enabled;
    bool saved_ubsan = im->ubsan_enabled;
    size_t saved_heap_lim = im->heap_limit;
    size_t saved_stk_lim = im->stack_limit;
    uint32_t saved_reg_lim = im->reg_limit;
    uint32_t saved_depth_lim = im->call_depth_limit;
    const ZeusInterpHostRegion *saved_hr = im->host_regions;
    size_t saved_hrc = im->host_region_count;
    const volatile int *saved_intr = im->interrupt_flag;
    ZeusBuf *saved_cap = im->stdout_capture;
    bool saved_dbg_active = im->debug_active;
    ZeusInterpDebugHook saved_dbg_hook = im->debug_hook;
    void *saved_dbg_ud = im->debug_ud;
    zeus_interp_free(im);
    zeus_arena_init(&im->arena, 8u * 1024u);
    im->target = ir->target;
    im->diags = diags;
    im->sandbox_flags = saved_sb;
    im->safec_enabled = saved_safec;
    im->ubsan_enabled = saved_ubsan;
    im->heap_limit = saved_heap_lim;
    im->stack_limit = saved_stk_lim;
    im->reg_limit = saved_reg_lim;
    im->call_depth_limit = saved_depth_lim;
    im->host_regions = saved_hr;
    im->host_region_count = saved_hrc;
    im->interrupt_flag = saved_intr;
    im->stdout_capture = saved_cap;
    im->debug_active = saved_dbg_active;
    im->debug_hook = saved_dbg_hook;
    im->debug_ud = saved_dbg_ud;

    /* 1. Count functions (including external declarations for function pointers) and bb_tags */
    uint32_t fcnt = 0u;
    uint32_t total_bbs = 0u;
    for (const ZeusIrFunc *fn = ir->funcs; fn != NULL; fn = fn->next) {
        fcnt++;
        if (fn->is_defined) { total_bbs += fn->block_count; }
    }
    im->func_count = fcnt;
    if (fcnt > 0u) {
        im->funcs = ZEUS_ARENA_NEW_ARRAY(&im->arena, ZeusInterpFunc, fcnt);
        im->fn_tags = (uint8_t *)calloc(fcnt, 1u);
        if (im->funcs == NULL || im->fn_tags == NULL) {
            zeus_interp_free(im);
            return false;
        }
    }
    im->total_bb_tags = total_bbs;
    if (total_bbs > 0u) {
        im->bb_tags = (uint8_t *)calloc(total_bbs, 1u);
        if (im->bb_tags == NULL) {
            zeus_interp_free(im);
            return false;
        }
    }

    /* Populate function metadata & register function symbols (with unique fn_tags pointers) */
    uint32_t fi = 0u;
    uint32_t bb_cursor = 0u;
    for (const ZeusIrFunc *fn = ir->funcs; fn != NULL; fn = fn->next, fi++) {
        ZeusInterpFunc *bf = &im->funcs[fi];
        memset(bf, 0, sizeof(*bf));
        bf->name = fn->name.ptr != NULL ? zeus_arena_strdup(&im->arena, fn->name.ptr) : NULL;
        bf->ret_type = fn->ret_type;
        bf->ret_abi = fn->ret_abi;
        bf->param_count = fn->param_count;
        bf->is_defined = fn->is_defined;
        bf->is_static = fn->is_static;
        bf->is_variadic = fn->is_variadic;
        bf->is_constructor = fn->is_constructor;
        bf->is_destructor = fn->is_destructor;
        bf->ctor_priority = fn->ctor_priority;
        bf->dtor_priority = fn->dtor_priority;
        const char *fn_src_file = (fn->src_filename != NULL) ? fn->src_filename : ir->src_filename;
        bf->src_file = (fn_src_file != NULL)
                           ? zeus_arena_strdup(&im->arena, fn_src_file)
                           : NULL;
        bf->src_line = fn->src_line;
        bf->bb_tag_base = bb_cursor;
        if (fn->is_defined) { bb_cursor += fn->block_count; }

        if (fn->param_count > 0u) {
            bf->param_types = ZEUS_ARENA_NEW_ARRAY(&im->arena, ZeusIrType, fn->param_count);
            bf->param_abis = ZEUS_ARENA_NEW_ARRAY(&im->arena, ZeusAbiType, fn->param_count);
            if (bf->param_types == NULL || bf->param_abis == NULL) {
                zeus_interp_free(im);
                return false;
            }
            memcpy(bf->param_types, fn->param_types, (size_t)fn->param_count * sizeof(ZeusIrType));
            memcpy(bf->param_abis, fn->param_abis, (size_t)fn->param_count * sizeof(ZeusAbiType));
        }
        if (bf->name != NULL) {
            if (!im_add_sym(im, bf->name, &im->fn_tags[fi], true, fi)) {
                zeus_interp_free(im);
                return false;
            }
        }
        /* Also register block label addr_syms so static jump tables in globals can relocate them */
        if (fn->is_defined) {
            for (uint32_t b = 0u; b < fn->block_count; b++) {
                if (fn->blocks[b].addr_sym.ptr != NULL) {
                    const char *ls = zeus_arena_strdup(&im->arena, fn->blocks[b].addr_sym.ptr);
                    if (ls == NULL ||
                        !im_add_sym(im, ls, &im->bb_tags[bf->bb_tag_base + b], false, 0u)) {
                        zeus_interp_free(im);
                        return false;
                    }
                }
            }
        }
    }

    /* 2. Lay out rodata, data/bss, and TLS into contiguous aligned host memory buffers */
    uint64_t ro_sz = 0u, data_sz = 0u, tls_sz = 0u;
    uint32_t data_cnt = 0u;
    uint32_t ro_cnt = 0u;
    for (const ZeusIrData *d = ir->rodata; d != NULL; d = d->next) {
        uint64_t al = d->align > 0u ? (uint64_t)d->align : 1u;
        if (!zeus_align_up_u64(ro_sz, al, &ro_sz) || !zeus_add_u64(ro_sz, d->len, &ro_sz)) {
            zeus_interp_free(im); return false;
        }
        data_cnt++;
        ro_cnt++;
    }
    for (const ZeusIrData *g = ir->globals; g != NULL; g = g->next) {
        if (!g->is_defined) { continue; }
        uint64_t al = g->align > 0u ? (uint64_t)g->align : 1u;
        uint64_t *cur = g->is_tls ? &tls_sz : &data_sz;
        if (!zeus_align_up_u64(*cur, al, cur) || !zeus_add_u64(*cur, g->len, cur)) {
            zeus_interp_free(im); return false;
        }
        data_cnt++;
    }

    /* Enforce overflow-checked static data cap (bounded by heap_limit when configured, or 256 MiB max) */
    uint64_t static_total = 0u;
    uint64_t static_cap = (im->heap_limit > 0u) ? (uint64_t)im->heap_limit
                                                : (UINT64_C(256) * 1024u * 1024u);
    if (!zeus_add_u64(ro_sz, data_sz, &static_total) ||
        !zeus_add_u64(static_total, tls_sz, &static_total) ||
        static_total > static_cap) {
        if (diags != NULL) {
            ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                           "interpreter: static data size (%llu bytes) exceeds limit (%llu bytes)",
                           (unsigned long long)static_total, (unsigned long long)static_cap);
        }
        zeus_interp_free(im);
        return false;
    }

    if (ro_sz > 0u) {
        uint64_t alloc_ro = 0u;
        if (!zeus_add_u64(ro_sz, 64u, &alloc_ro) || alloc_ro > (uint64_t)SIZE_MAX) {
            zeus_interp_free(im); return false;
        }
        im->rodata_raw = (uint8_t *)calloc(1u, (size_t)alloc_ro);
        if (im->rodata_raw == NULL) { zeus_interp_free(im); return false; }
        uintptr_t p = ((uintptr_t)im->rodata_raw + 63u) & ~(uintptr_t)63u;
        im->rodata_mem = (uint8_t *)p;
        im->rodata_size = (size_t)ro_sz;
    }
    if (ro_cnt > 0u) {
        im->rodata_spans = ZEUS_ARENA_NEW_ARRAY(&im->arena, ZeusInterpRodataSpan, ro_cnt);
        if (im->rodata_spans == NULL) { zeus_interp_free(im); return false; }
        im->rodata_span_count = 0u;
    }
    if (data_sz > 0u) {
        uint64_t alloc_da = 0u;
        if (!zeus_add_u64(data_sz, 64u, &alloc_da) || alloc_da > (uint64_t)SIZE_MAX) {
            zeus_interp_free(im); return false;
        }
        im->data_raw = (uint8_t *)calloc(1u, (size_t)alloc_da);
        if (im->data_raw == NULL) { zeus_interp_free(im); return false; }
        uintptr_t p = ((uintptr_t)im->data_raw + 63u) & ~(uintptr_t)63u;
        im->data_mem = (uint8_t *)p;
        im->data_size = (size_t)data_sz;
    }
    if (tls_sz > 0u) {
        uint64_t alloc_tl = 0u;
        if (!zeus_add_u64(tls_sz, 64u, &alloc_tl) || alloc_tl > (uint64_t)SIZE_MAX) {
            zeus_interp_free(im); return false;
        }
        im->tls_raw = (uint8_t *)calloc(1u, (size_t)alloc_tl);
        if (im->tls_raw == NULL) { zeus_interp_free(im); return false; }
        uintptr_t p = ((uintptr_t)im->tls_raw + 63u) & ~(uintptr_t)63u;
        im->tls_mem = (uint8_t *)p;
        im->tls_size = (size_t)tls_sz;
    }

    DataPlacement *placements = data_cnt > 0u
                                    ? (DataPlacement *)calloc(data_cnt, sizeof(DataPlacement))
                                    : NULL;
    if (data_cnt > 0u && placements == NULL) { zeus_interp_free(im); return false; }

    uint32_t pidx = 0u;
    uint64_t ro_cur = 0u, data_cur = 0u, tls_cur = 0u;
    for (const ZeusIrData *d = ir->rodata; d != NULL; d = d->next) {
        uint64_t al = d->align > 0u ? (uint64_t)d->align : 1u;
        (void)zeus_align_up_u64(ro_cur, al, &ro_cur);
        if (d->bytes != NULL && d->len > 0u) {
            memcpy(im->rodata_mem + ro_cur, d->bytes, d->len);
        }
        if (im->rodata_spans != NULL && d->len > 0u) {
            im->rodata_spans[im->rodata_span_count].off = (size_t)ro_cur;
            im->rodata_spans[im->rodata_span_count].len = d->len;
            im->rodata_span_count++;
        }
        const char *dn = zeus_arena_strdup(&im->arena, d->name.ptr);
        if (dn == NULL || !im_add_sym(im, dn, im->rodata_mem + ro_cur, false, 0u)) {
            free(placements); zeus_interp_free(im); return false;
        }
        placements[pidx].data = d;
        placements[pidx].base = im->rodata_mem;
        placements[pidx].off = ro_cur;
        placements[pidx].sec_kind = 0u;
        pidx++;
        ro_cur += d->len;
    }
    for (const ZeusIrData *g = ir->globals; g != NULL; g = g->next) {
        if (!g->is_defined) { continue; }
        uint64_t al = g->align > 0u ? (uint64_t)g->align : 1u;
        uint64_t *cur = g->is_tls ? &tls_cur : &data_cur;
        uint8_t *base = g->is_tls ? im->tls_mem : im->data_mem;
        (void)zeus_align_up_u64(*cur, al, cur);
        if (g->bytes != NULL && g->len > 0u) {
            memcpy(base + *cur, g->bytes, g->len);
        }
        const char *gn = zeus_arena_strdup(&im->arena, g->name.ptr);
        if (gn == NULL || !im_add_sym(im, gn, base + *cur, false, 0u)) {
            free(placements); zeus_interp_free(im); return false;
        }
        if (im->global_count >= im->global_cap) {
            uint32_t nc = im->global_cap != 0u ? im->global_cap * 2u : 16u;
            ZeusInterpGlobalDesc *ng = (ZeusInterpGlobalDesc *)zeus_realloc_array(
                im->globals, (size_t)nc, sizeof(ZeusInterpGlobalDesc));
            if (ng == NULL) {
                free(placements); zeus_interp_free(im); return false;
            }
            im->globals = ng;
            im->global_cap = nc;
        }
        ZeusInterpGlobalDesc *gd = &im->globals[im->global_count++];
        gd->name = gn;
        gd->addr = base + *cur;
        gd->size = g->len;
        gd->is_tls = g->is_tls;
        gd->c_type = (g->c_type != NULL) ? zeus_interp_clone_type(&im->arena, g->c_type) : NULL;
        placements[pidx].data = g;
        placements[pidx].base = base;
        placements[pidx].off = *cur;
        placements[pidx].sec_kind = g->is_tls ? 2u : 1u;
        pidx++;
        *cur += g->len;
    }

    /* 3. Apply data relocations (real host pointers + addends) and record for .zbc */
    uint32_t total_relocs = 0u;
    for (uint32_t i = 0u; i < pidx; i++) {
        for (const ZeusIrDataReloc *r = placements[i].data->relocs; r != NULL; r = r->next) {
            total_relocs++;
        }
    }
    if (total_relocs > 0u) {
        im->data_relocs = ZEUS_ARENA_NEW_ARRAY(&im->arena, ZeusInterpDataReloc, total_relocs);
        if (im->data_relocs == NULL) {
            free(placements); zeus_interp_free(im); return false;
        }
        im->data_reloc_count = 0u;
    }
    for (uint32_t i = 0u; i < pidx; i++) {
        const ZeusIrData *d = placements[i].data;
        for (const ZeusIrDataReloc *r = d->relocs; r != NULL; r = r->next) {
            if (r->offset + sizeof(uintptr_t) > d->len) {
                free(placements); zeus_interp_free(im); return false;
            }
            ZeusInterpPtrRef pref;
            void *target = resolve_sym_address(im, r->sym.ptr, host_sym_cb, host_sym_ud, &pref);
            pref.addend = r->addend;
            uintptr_t val = (uintptr_t)target + (uintptr_t)r->addend;
            memcpy(placements[i].base + placements[i].off + r->offset, &val, sizeof(val));
            if (im->data_relocs != NULL && im->data_reloc_count < total_relocs) {
                ZeusInterpDataReloc *dr = &im->data_relocs[im->data_reloc_count++];
                dr->section = placements[i].sec_kind;
                dr->offset = placements[i].off + r->offset;
                dr->ref = pref;
            }
        }
    }
    free(placements);

    /* 4. Lower every defined IR function to flat 3-address bytecode */
    fi = 0u;
    for (const ZeusIrFunc *fn = ir->funcs; fn != NULL; fn = fn->next, fi++) {
        if (!fn->is_defined) { continue; }
        if (!lower_one_func(im, fn, &im->funcs[fi], host_sym_cb, host_sym_ud, diags)) {
            zeus_interp_free(im);
            return false;
        }
    }

    return true;
}
