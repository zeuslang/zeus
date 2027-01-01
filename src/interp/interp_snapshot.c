#include "interp/interp.h"

#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * Durable Coroutine Checkpoint & Restore ("ZSNP" Binary Format)
 * 100% pure ISO C11, zero mutable globals, zero raw host pointer rehydration.
 * ========================================================================= */

#define ZSNP_VERSION       1u
#define ZSNP_HEADER_SIZE   152u
#define ZSNP_MAX_FRAMES    4096u
#define ZSNP_MAX_VA_SPANS  4096u
#define ZSNP_MAX_JMPS      4096u
#define ZSNP_MAX_HEAPS     65536u
#define ZSNP_MAX_RETAINED  65536u
#define ZSNP_MAX_RELOCS    (4u * 1024u * 1024u)
#define ZSNP_MAX_STACK     (64u * 1024u * 1024u)
#define ZSNP_MAX_REGS      (4u * 1024u * 1024u)
#define ZSNP_MAX_VA        (16u * 1024u * 1024u)

typedef enum SnapTargetKind {
    SNAP_TGT_NULL        = 0,
    SNAP_TGT_RODATA      = 1,
    SNAP_TGT_DATA        = 2,
    SNAP_TGT_TLS         = 3,
    SNAP_TGT_STACK       = 4,
    SNAP_TGT_VA          = 5,
    SNAP_TGT_HEAP        = 6,
    SNAP_TGT_FN          = 7,
    SNAP_TGT_BB          = 8,
    SNAP_TGT_RETAINED_RO = 9,
    SNAP_TGT_STDIO       = 10
} SnapTargetKind;

typedef enum SnapDstKind {
    SNAP_DST_REG      = 0,
    SNAP_DST_INIT_ARG = 1,
    SNAP_DST_STACK    = 2,
    SNAP_DST_VA       = 3,
    SNAP_DST_DATA     = 4,
    SNAP_DST_TLS      = 5,
    SNAP_DST_HEAP     = 6
} SnapDstKind;

typedef struct SnapPtr {
    uint8_t kind;    /* SnapTargetKind */
    uint32_t idx;    /* alloc_idx / func_idx / bb_idx / stdio_id */
    uint64_t off;    /* byte offset within region */
} SnapPtr;

typedef struct SnapReloc {
    uint8_t dst_kind; /* SnapDstKind */
    uint32_t dst_idx; /* heap alloc index for SNAP_DST_HEAP */
    uint64_t dst_off; /* byte offset in dst region */
    SnapPtr target;
} SnapReloc;

typedef struct SnapRelocVec {
    SnapReloc *items;
    uint32_t count;
    uint32_t cap;
} SnapRelocVec;

static ZeusStatus snap_err(ZeusDiagList *diags, ZeusStatus st, const char *msg) {
    if (diags != NULL) {
        ZeusSourceLoc loc = {"<zsnap>", 0u, 0u, 0u, 0u};
        zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc, msg);
    }
    return st;
}

static bool reloc_vec_push(SnapRelocVec *v, const SnapReloc *r) {
    if (v->count >= ZSNP_MAX_RELOCS) { return false; }
    if (v->count >= v->cap) {
        uint32_t nc = v->cap != 0u ? v->cap * 2u : 64u;
        if (nc > ZSNP_MAX_RELOCS) { nc = ZSNP_MAX_RELOCS; }
        SnapReloc *ni = (SnapReloc *)zeus_realloc_array(v->items, (size_t)nc, sizeof(SnapReloc));
        if (ni == NULL) { return false; }
        v->items = ni;
        v->cap = nc;
    }
    v->items[v->count++] = *r;
    return true;
}

static bool snap_is_host_region_ptr(const ZeusInterpModule *im, const void *p) {
    if (im == NULL || p == NULL || im->host_regions == NULL) { return false; }
    uintptr_t up = (uintptr_t)p;
    for (size_t i = 0u; i < im->host_region_count; i++) {
        uintptr_t b = im->host_regions[i].base;
        size_t l = im->host_regions[i].len;
        if (l > 0u && up >= b && (up - b) <= l) {
            return true;
        }
    }
    return false;
}

static bool snap_classify_ptr(const ZeusInterpModule *im, const ZeusInterpCoro *coro,
                              const void *p, SnapPtr *out) {
    memset(out, 0, sizeof(*out));
    if (p == NULL) {
        out->kind = (uint8_t)SNAP_TGT_NULL;
        return true;
    }
    uintptr_t up = (uintptr_t)p;

    /* Pass 1: exact / strict-interior matches [base, base + size) BEFORE any one-past-end!
     * (Adjacent malloc blocks often have block[i] + size == block[i+1], so strict interior
     * MUST always win over one-past-end of a neighboring allocation!) */

    /* 1. Function tag */
    if (im->fn_tags != NULL && im->func_count > 0u &&
        up >= (uintptr_t)im->fn_tags &&
        up < (uintptr_t)im->fn_tags + (uintptr_t)im->func_count) {
        out->kind = (uint8_t)SNAP_TGT_FN;
        out->idx = (uint32_t)(up - (uintptr_t)im->fn_tags);
        return true;
    }
    /* 2. Computed-goto block tag */
    if (im->bb_tags != NULL && im->total_bb_tags > 0u &&
        up >= (uintptr_t)im->bb_tags &&
        up < (uintptr_t)im->bb_tags + (uintptr_t)im->total_bb_tags) {
        out->kind = (uint8_t)SNAP_TGT_BB;
        out->idx = (uint32_t)(up - (uintptr_t)im->bb_tags);
        return true;
    }
    /* 3. Guest coroutine stack (strict interior) */
    if (coro->stack_mem != NULL && coro->stack_top > 0u &&
        up >= (uintptr_t)coro->stack_mem &&
        up < (uintptr_t)coro->stack_mem + coro->stack_top) {
        out->kind = (uint8_t)SNAP_TGT_STACK;
        out->off = (uint64_t)(up - (uintptr_t)coro->stack_mem);
        return true;
    }
    /* 4. Guest coroutine VA buffer (strict interior) */
    if (coro->va_mem != NULL && coro->va_top > 0u &&
        up >= (uintptr_t)coro->va_mem &&
        up < (uintptr_t)coro->va_mem + coro->va_top) {
        out->kind = (uint8_t)SNAP_TGT_VA;
        out->off = (uint64_t)(up - (uintptr_t)coro->va_mem);
        return true;
    }
    /* 5. Module .rodata (strict interior) */
    if (im->rodata_mem != NULL && im->rodata_size > 0u &&
        up >= (uintptr_t)im->rodata_mem &&
        up < (uintptr_t)im->rodata_mem + im->rodata_size) {
        out->kind = (uint8_t)SNAP_TGT_RODATA;
        out->off = (uint64_t)(up - (uintptr_t)im->rodata_mem);
        return true;
    }
    /* 6. Module .data / .bss (strict interior) */
    if (im->data_mem != NULL && im->data_size > 0u &&
        up >= (uintptr_t)im->data_mem &&
        up < (uintptr_t)im->data_mem + im->data_size) {
        out->kind = (uint8_t)SNAP_TGT_DATA;
        out->off = (uint64_t)(up - (uintptr_t)im->data_mem);
        return true;
    }
    /* 7. Module .tls (strict interior) */
    if (im->tls_mem != NULL && im->tls_size > 0u &&
        up >= (uintptr_t)im->tls_mem &&
        up < (uintptr_t)im->tls_mem + im->tls_size) {
        out->kind = (uint8_t)SNAP_TGT_TLS;
        out->off = (uint64_t)(up - (uintptr_t)im->tls_mem);
        return true;
    }
    /* 8. Tracked guest heap allocations (strict interior) */
    for (size_t i = 0u; i < im->guest_alloc_count; i++) {
        uintptr_t base = (uintptr_t)im->guest_allocs[i].ptr;
        size_t sz = im->guest_allocs[i].size;
        if (base != 0u && sz > 0u && up >= base && (up - base) < sz) {
            out->kind = (uint8_t)SNAP_TGT_HEAP;
            out->idx = (uint32_t)i;
            out->off = (uint64_t)(up - base);
            return true;
        }
    }
    /* 9. Retained rodata from hot-reload (strict interior) */
    for (size_t i = 0u; i < im->retained_rodata_count; i++) {
        uintptr_t base = (uintptr_t)im->retained_rodata[i].ptr;
        size_t sz = im->retained_rodata[i].size;
        if (base != 0u && sz > 0u && up >= base && (up - base) < sz) {
            out->kind = (uint8_t)SNAP_TGT_RETAINED_RO;
            out->idx = (uint32_t)i;
            out->off = (uint64_t)(up - base);
            return true;
        }
    }
    /* 10. Standard stdio globals (if I/O is permitted) */
    if ((im->sandbox_flags & (ZEUS_SANDBOX_NO_IO | ZEUS_SANDBOX_NO_DEFAULT_LIBC)) == 0u) {
        void *s_in = zeus_interp_ffi_lookup_data_sym("stdin");
        void *s_out = zeus_interp_ffi_lookup_data_sym("stdout");
        void *s_err = zeus_interp_ffi_lookup_data_sym("stderr");
        if (s_in != NULL && p == s_in) { out->kind = (uint8_t)SNAP_TGT_STDIO; out->idx = 0u; return true; }
        if (s_out != NULL && p == s_out) { out->kind = (uint8_t)SNAP_TGT_STDIO; out->idx = 1u; return true; }
        if (s_err != NULL && p == s_err) { out->kind = (uint8_t)SNAP_TGT_STDIO; out->idx = 2u; return true; }
    }

    /* Pass 2: one-past-the-end pointers (only when no strict interior match exists) */
    if (coro->stack_mem != NULL && coro->stack_top > 0u &&
        up == (uintptr_t)coro->stack_mem + coro->stack_top) {
        out->kind = (uint8_t)SNAP_TGT_STACK;
        out->off = (uint64_t)coro->stack_top;
        return true;
    }
    if (coro->va_mem != NULL && coro->va_top > 0u &&
        up == (uintptr_t)coro->va_mem + coro->va_top) {
        out->kind = (uint8_t)SNAP_TGT_VA;
        out->off = (uint64_t)coro->va_top;
        return true;
    }
    if (im->rodata_mem != NULL && im->rodata_size > 0u &&
        up == (uintptr_t)im->rodata_mem + im->rodata_size) {
        out->kind = (uint8_t)SNAP_TGT_RODATA;
        out->off = (uint64_t)im->rodata_size;
        return true;
    }
    if (im->data_mem != NULL && im->data_size > 0u &&
        up == (uintptr_t)im->data_mem + im->data_size) {
        out->kind = (uint8_t)SNAP_TGT_DATA;
        out->off = (uint64_t)im->data_size;
        return true;
    }
    if (im->tls_mem != NULL && im->tls_size > 0u &&
        up == (uintptr_t)im->tls_mem + im->tls_size) {
        out->kind = (uint8_t)SNAP_TGT_TLS;
        out->off = (uint64_t)im->tls_size;
        return true;
    }
    for (size_t i = 0u; i < im->guest_alloc_count; i++) {
        uintptr_t base = (uintptr_t)im->guest_allocs[i].ptr;
        size_t sz = im->guest_allocs[i].size;
        if (base != 0u && up == base + sz) {
            out->kind = (uint8_t)SNAP_TGT_HEAP;
            out->idx = (uint32_t)i;
            out->off = (uint64_t)sz;
            return true;
        }
    }
    for (size_t i = 0u; i < im->retained_rodata_count; i++) {
        uintptr_t base = (uintptr_t)im->retained_rodata[i].ptr;
        size_t sz = im->retained_rodata[i].size;
        if (base != 0u && up == base + sz) {
            out->kind = (uint8_t)SNAP_TGT_RETAINED_RO;
            out->idx = (uint32_t)i;
            out->off = (uint64_t)sz;
            return true;
        }
    }
    return false;
}

/* Mark VM registers in `fn` that hold pointer values (for host-ptr detection & anti-smuggling) */
static void mark_func_ptr_regs(const ZeusInterpFunc *fn, uint8_t *is_ptr) {
    if (fn == NULL || is_ptr == NULL || fn->reg_count == 0u) { return; }
    uint32_t rc = fn->reg_count;
    memset(is_ptr, 0, rc);

    for (uint32_t pc = 0u; pc < fn->code_count; pc++) {
        const ZeusBcInst *ins = &fn->code[pc];
        ZeusBcOp op = (ZeusBcOp)ins->op;

        if (ins->dst < rc) {
            switch (op) {
                case BC_ADDR_PTR:
                case BC_ALLOCA:
                case BC_DYN_ALLOCA:
                case BC_FRAME_ADDR:
                case BC_LOAD_PTR:
                case BC_INTTOPTR:
                case BC_ARG_AGG:
                case BC_INDIRECT_BR:
                    is_ptr[ins->dst] = 1u;
                    break;
                case BC_ARG_SCALAR:
                    if (ins->type == (uint8_t)IR_PTR ||
                        (ins->a < fn->param_count && fn->param_types != NULL &&
                         fn->param_types[ins->a] == IR_PTR)) {
                        is_ptr[ins->dst] = 1u;
                    }
                    break;
                case BC_LOAD:
                case BC_ATOMIC_LOAD:
                case BC_CALL:
                case BC_VA_ARG:
                case BC_MOV:
                case BC_MOV64:
                case BC_SELECT:
                case BC_ADD64:
                case BC_ADD64_IMM:
                case BC_SUB64:
                case BC_ADD:
                case BC_SUB:
                    if (ins->type == (uint8_t)IR_PTR) {
                        is_ptr[ins->dst] = 1u;
                    }
                    break;
                default:
                    break;
            }
        }

        /* Any register directly dereferenced as an address operand is pointer-typed */
        switch (op) {
            case BC_LOAD:
            case BC_LOAD8:
            case BC_LOAD16:
            case BC_LOAD32:
            case BC_LOAD64:
            case BC_LOAD_PTR:
            case BC_STORE:
            case BC_STORE8:
            case BC_STORE16:
            case BC_STORE32:
            case BC_STORE64:
            case BC_STORE_PTR:
            case BC_VLOAD:
            case BC_VSTORE:
            case BC_ATOMIC_LOAD:
            case BC_ATOMIC_STORE:
            case BC_ATOMIC_RMW:
            case BC_CAS:
            case BC_ATOMIC_CAS16:
            case BC_VA_START:
            case BC_VA_ARG:
                if (ins->a < rc) { is_ptr[ins->a] = 1u; }
                break;
            case BC_ATOMIC_LOAD16:
            case BC_ATOMIC_STORE16:
                if (ins->a < rc) { is_ptr[ins->a] = 1u; }
                if (ins->b < rc) { is_ptr[ins->b] = 1u; }
                break;
            case BC_CALL:
                if (ins->a < fn->call_count && fn->calls != NULL) {
                    const ZeusBcCallSite *cs = &fn->calls[ins->a];
                    if (cs->indirect_reg != ZEUS_IR_NONE && cs->indirect_reg < rc) {
                        is_ptr[cs->indirect_reg] = 1u;
                    }
                    if (cs->ret_ptr_reg != ZEUS_IR_NONE && cs->ret_ptr_reg < rc) {
                        is_ptr[cs->ret_ptr_reg] = 1u;
                    }
                }
                break;
            default:
                break;
        }
    }

    /* Fixed-point taint propagation through moves, selects, and pointer arithmetic */
    bool changed = true;
    for (int iter = 0; iter < 64 && changed; iter++) {
        changed = false;
        for (uint32_t pc = 0u; pc < fn->code_count; pc++) {
            const ZeusBcInst *ins = &fn->code[pc];
            if (ins->dst >= rc || is_ptr[ins->dst] != 0u) { continue; }
            switch ((ZeusBcOp)ins->op) {
                case BC_MOV:
                case BC_MOV64:
                    /* Skip PHI cycle-breaker scratch reg (emitted with IR_VOID) to avoid mixed-type false positives */
                    if (ins->type == (uint8_t)IR_VOID && ins->dst + 1u == rc) { break; }
                    if (ins->a < rc && is_ptr[ins->a] != 0u) {
                        is_ptr[ins->dst] = 1u;
                        changed = true;
                    }
                    break;
                case BC_SELECT:
                    if (fn->aux_u32 != NULL && ins->b + 1u < fn->aux_u32_count) {
                        uint32_t rb = fn->aux_u32[ins->b];
                        uint32_t rc_r = fn->aux_u32[ins->b + 1u];
                        if ((rb < rc && is_ptr[rb] != 0u) || (rc_r < rc && is_ptr[rc_r] != 0u)) {
                            is_ptr[ins->dst] = 1u;
                            changed = true;
                        }
                    }
                    break;
                case BC_ADD64_IMM:
                    if (ins->a < rc && is_ptr[ins->a] != 0u) {
                        is_ptr[ins->dst] = 1u;
                        changed = true;
                    }
                    break;
                case BC_ADD64:
                case BC_ADD:
                    if ((ins->a < rc && is_ptr[ins->a] != 0u) ||
                        (ins->b < rc && is_ptr[ins->b] != 0u)) {
                        is_ptr[ins->dst] = 1u;
                        changed = true;
                    }
                    break;
                case BC_SUB64:
                case BC_SUB:
                    /* ptr - offset is a pointer; ptr - ptr is ptrdiff_t (integer) */
                    if (ins->a < rc && is_ptr[ins->a] != 0u &&
                        (ins->b >= rc || is_ptr[ins->b] == 0u)) {
                        is_ptr[ins->dst] = 1u;
                        changed = true;
                    }
                    break;
                default:
                    break;
            }
        }
    }
}

static bool is_step_pause_op(uint8_t op) {
    switch ((ZeusBcOp)op) {
        case BC_CALL:
        case BC_JMP:
        case BC_BR:
        case BC_BR_ICMP64:
        case BC_BR_ICMP32:
        case BC_FOR_STEP64:
        case BC_FOR_STEP32:
        case BC_FOR_SLT64:
        case BC_FOR_SLE64:
        case BC_FOR_SLT32:
        case BC_FOR_SLE32:
        case BC_SWITCH:
        case BC_INDIRECT_BR:
        case BC_RET:
        case BC_TRAP:
        case BC_UNREACHABLE:
            return true;
        default:
            return false;
    }
}

/* Recursively validate typed pointer fields in globals (when ZeusType metadata is present) */
static bool check_typed_global_ptrs(const ZeusType *ty, const uint8_t *base, size_t off, size_t max_sz,
                                    const ZeusInterpModule *im, const ZeusInterpCoro *coro,
                                    uint32_t depth) {
    if (ty == NULL || depth > 24u) { return true; }
    if (ty->kind == TY_PTR) {
        if (off + sizeof(void *) <= max_sz) {
            void *p = NULL;
            memcpy(&p, base + off, sizeof(p));
            SnapPtr sp;
            if (p != NULL && !snap_classify_ptr(im, coro, p, &sp)) {
                return false;
            }
        }
        return true;
    }
    if ((ty->kind == TY_ARRAY || ty->kind == TY_VECTOR) && ty->base != NULL && ty->base->size > 0u) {
        size_t esz = (size_t)ty->base->size;
        size_t cnt = (ty->array_len > 65536u) ? 65536u : (size_t)ty->array_len;
        for (size_t i = 0u; i < cnt && off + (i + 1u) * esz <= max_sz; i++) {
            if (!check_typed_global_ptrs(ty->base, base, off + i * esz, max_sz, im, coro, depth + 1u)) {
                return false;
            }
        }
        return true;
    }
    if (ty->kind == TY_STRUCT) {
        for (const ZeusField *f = ty->fields; f != NULL; f = f->next) {
            if (f->bit_width != 0u || f->type == NULL) { continue; }
            if (!check_typed_global_ptrs(f->type, base, off + (size_t)f->offset, max_sz,
                                         im, coro, depth + 1u)) {
                return false;
            }
        }
        return true;
    }
    return true;
}

static bool scan_buffer_ptrs(const ZeusInterpModule *im, const ZeusInterpCoro *coro,
                             uint8_t *buf_copy, size_t sz,
                             uint8_t dst_kind, uint32_t dst_idx,
                             SnapRelocVec *relocs, ZeusDiagList *diags) {
    if (buf_copy == NULL || sz < sizeof(void *)) { return true; }
    size_t step = sizeof(void *);
    for (size_t off = 0u; off + step <= sz; off += step) {
        void *p = NULL;
        memcpy(&p, buf_copy + off, step);
        if (p == NULL) { continue; }
        if (snap_is_host_region_ptr(im, p)) {
            (void)snap_err(diags, ZEUS_ERR_INVALID_ARG,
                           "coro snapshot: cannot serialize host-region pointer");
            return false;
        }
        SnapPtr sp;
        if (snap_classify_ptr(im, coro, p, &sp) && sp.kind != (uint8_t)SNAP_TGT_NULL) {
            SnapReloc r;
            r.dst_kind = dst_kind;
            r.dst_idx = dst_idx;
            r.dst_off = (uint64_t)off;
            r.target = sp;
            if (!reloc_vec_push(relocs, &r)) { return false; }
            memset(buf_copy + off, 0, step);
        }
    }
    return true;
}

static bool write_snap_ptr(ZeusBuf *b, const SnapPtr *p) {
    return zeus_buf_push_u8(b, p->kind) &&
           zeus_buf_push_u8(b, 0u) &&
           zeus_buf_push_le16(b, 0u) &&
           zeus_buf_push_le32(b, p->idx) &&
           zeus_buf_push_le64(b, p->off);
}

ZeusStatus zeus_interp_vm_coro_snapshot(ZeusContext *ctx, ZeusInterpModule *im, ZeusInterpCoro *coro,
                                      uint8_t **out_buf, size_t *out_len) {
    (void)ctx;
    if (im == NULL || coro == NULL || out_buf == NULL || out_len == NULL) {
        return ZEUS_ERR_INVALID_ARG;
    }
    *out_buf = NULL;
    *out_len = 0u;

    if (coro->im != im || coro->state != ZEUS_CORO_SUSPENDED) {
        return snap_err(im->diags, ZEUS_ERR_INVALID_ARG,
                        "coro snapshot: coroutine must be in SUSPENDED state");
    }
    if (coro->frame_top == 0u || coro->frame_mem == NULL ||
        coro->reg_mem == NULL || coro->stack_mem == NULL) {
        return snap_err(im->diags, ZEUS_ERR_INVALID_ARG,
                        "coro snapshot: invalid coroutine execution buffers");
    }
    if (coro->frame_top > ZSNP_MAX_FRAMES ||
        im->guest_alloc_count > ZSNP_MAX_HEAPS ||
        im->retained_rodata_count > ZSNP_MAX_RETAINED) {
        return snap_err(im->diags, ZEUS_ERR_LIMIT,
                        "coro snapshot: coroutine state exceeds serialization limits");
    }

    const ZeusInterpVmFrame *frames = (const ZeusInterpVmFrame *)coro->frame_mem;

    /* 1. Validate yield_val pointer & frame ret_agg_ptrs */
    SnapPtr yield_ptr;
    memset(&yield_ptr, 0, sizeof(yield_ptr));
    uint64_t yield_raw = 0u;
    switch (coro->yield_val.kind) {
        case ZEUS_VAL_I64: yield_raw = (uint64_t)coro->yield_val.i64; break;
        case ZEUS_VAL_U64: yield_raw = coro->yield_val.u64; break;
        case ZEUS_VAL_F32: yield_raw = (uint64_t)zeus_f32_to_u32(coro->yield_val.f32); break;
        case ZEUS_VAL_F64: yield_raw = zeus_f64_to_u64(coro->yield_val.f64); break;
        case ZEUS_VAL_PTR:
            if (coro->yield_val.ptr != NULL) {
                if (snap_is_host_region_ptr(im, coro->yield_val.ptr) ||
                    !snap_classify_ptr(im, coro, coro->yield_val.ptr, &yield_ptr)) {
                    return snap_err(im->diags, ZEUS_ERR_INVALID_ARG,
                                    "coro snapshot: cannot serialize unmapped host pointer in yield value");
                }
            }
            break;
        case ZEUS_VAL_VOID:
        default: break;
    }

    SnapPtr *frame_ret_ptrs = (SnapPtr *)calloc(coro->frame_top, sizeof(SnapPtr));
    if (frame_ret_ptrs == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
    for (uint32_t fi = 0u; fi < coro->frame_top; fi++) {
        if (frames[fi].ret_agg_ptr != NULL) {
            if (snap_is_host_region_ptr(im, frames[fi].ret_agg_ptr) ||
                !snap_classify_ptr(im, coro, frames[fi].ret_agg_ptr, &frame_ret_ptrs[fi])) {
                free(frame_ret_ptrs);
                return snap_err(im->diags, ZEUS_ERR_INVALID_ARG,
                                "coro snapshot: unmapped host pointer in frame aggregate return");
            }
        }
    }

    /* 2. Validate typed global pointers if ZeusType metadata exists */
    for (uint32_t gi = 0u; gi < im->global_count; gi++) {
        const ZeusInterpGlobalDesc *gd = &im->globals[gi];
        if (gd->c_type != NULL && gd->addr != NULL && gd->size > 0u) {
            if (!check_typed_global_ptrs(gd->c_type, (const uint8_t *)gd->addr, 0u, gd->size,
                                         im, coro, 0u)) {
                free(frame_ret_ptrs);
                return snap_err(im->diags, ZEUS_ERR_INVALID_ARG,
                                "coro snapshot: cannot serialize unmapped host pointer in global variable");
            }
        }
    }

    /* 3. Prepare mutable copies of regs, init_args, stack, va, data, tls, heap to scrub & relocate */
    ZeusVmReg *reg_copy = NULL;
    ZeusVmReg *init_copy = NULL;
    uint8_t *stack_copy = NULL;
    uint8_t *va_copy = NULL;
    uint8_t *data_copy = NULL;
    uint8_t *tls_copy = NULL;
    uint8_t **heap_copies = NULL;
    SnapRelocVec relocs;
    memset(&relocs, 0, sizeof(relocs));
    ZeusStatus st = ZEUS_OK;

    if (coro->reg_top > 0u) {
        reg_copy = (ZeusVmReg *)malloc(coro->reg_top * sizeof(ZeusVmReg));
        if (reg_copy == NULL) { st = ZEUS_ERR_OUT_OF_MEMORY; goto cleanup; }
        memcpy(reg_copy, coro->reg_mem, coro->reg_top * sizeof(ZeusVmReg));
    }
    if (coro->init_arg_count > 0u) {
        init_copy = (ZeusVmReg *)malloc((size_t)coro->init_arg_count * sizeof(ZeusVmReg));
        if (init_copy == NULL) { st = ZEUS_ERR_OUT_OF_MEMORY; goto cleanup; }
        memcpy(init_copy, coro->init_args, (size_t)coro->init_arg_count * sizeof(ZeusVmReg));
    }
    if (coro->stack_top > 0u) {
        stack_copy = (uint8_t *)malloc(coro->stack_top);
        if (stack_copy == NULL) { st = ZEUS_ERR_OUT_OF_MEMORY; goto cleanup; }
        memcpy(stack_copy, coro->stack_mem, coro->stack_top);
    }
    if (coro->va_top > 0u) {
        va_copy = (uint8_t *)malloc(coro->va_top);
        if (va_copy == NULL) { st = ZEUS_ERR_OUT_OF_MEMORY; goto cleanup; }
        memcpy(va_copy, coro->va_mem, coro->va_top);
    }
    if (im->data_size > 0u) {
        data_copy = (uint8_t *)malloc(im->data_size);
        if (data_copy == NULL) { st = ZEUS_ERR_OUT_OF_MEMORY; goto cleanup; }
        memcpy(data_copy, im->data_mem, im->data_size);
    }
    if (im->tls_size > 0u) {
        tls_copy = (uint8_t *)malloc(im->tls_size);
        if (tls_copy == NULL) { st = ZEUS_ERR_OUT_OF_MEMORY; goto cleanup; }
        memcpy(tls_copy, im->tls_mem, im->tls_size);
    }
    if (im->guest_alloc_count > 0u) {
        heap_copies = (uint8_t **)calloc(im->guest_alloc_count, sizeof(uint8_t *));
        if (heap_copies == NULL) { st = ZEUS_ERR_OUT_OF_MEMORY; goto cleanup; }
        for (size_t i = 0u; i < im->guest_alloc_count; i++) {
            size_t hsz = im->guest_allocs[i].size;
            if (hsz > 0u) {
                heap_copies[i] = (uint8_t *)malloc(hsz);
                if (heap_copies[i] == NULL) { st = ZEUS_ERR_OUT_OF_MEMORY; goto cleanup; }
                memcpy(heap_copies[i], im->guest_allocs[i].ptr, hsz);
            }
        }
    }

    /* 4. Mark pointer-typed registers across active frames & check for unmapped host pointers */
    uint8_t *reg_is_ptr = coro->reg_top > 0u ? (uint8_t *)calloc(coro->reg_top, 1u) : NULL;
    if (coro->reg_top > 0u && reg_is_ptr == NULL) { st = ZEUS_ERR_OUT_OF_MEMORY; goto cleanup; }

    for (uint32_t fi = 0u; fi < coro->frame_top; fi++) {
        const ZeusInterpVmFrame *fr = &frames[fi];
        if (fr->func_idx >= im->func_count) { continue; }
        const ZeusInterpFunc *fn = &im->funcs[fr->func_idx];
        if (fr->reg_base + fn->reg_count <= coro->reg_top && fn->reg_count > 0u) {
            mark_func_ptr_regs(fn, reg_is_ptr + fr->reg_base);
        }
        /* Also mark incoming IR_PTR arguments in reg_mem */
        if (fr->incoming_args != NULL && fr->incoming_argc > 0u) {
            uintptr_t ia = (uintptr_t)fr->incoming_args;
            uintptr_t rb = (uintptr_t)coro->reg_mem;
            if (ia >= rb && (ia - rb) % sizeof(ZeusVmReg) == 0u) {
                size_t base_idx = (size_t)((ia - rb) / sizeof(ZeusVmReg));
                for (uint32_t ai = 0u; ai < fr->incoming_argc && ai < fn->param_count; ai++) {
                    if (fn->param_types[ai] == IR_PTR && base_idx + ai < coro->reg_top) {
                        reg_is_ptr[base_idx + ai] = 1u;
                    }
                }
            }
        }
    }

    /* Scan reg_copy */
    for (size_t ri = 0u; ri < coro->reg_top; ri++) {
        void *p = reg_copy[ri].ptr;
        if (p == NULL) { continue; }
        if (snap_is_host_region_ptr(im, p)) {
            free(reg_is_ptr);
            st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG,
                          "coro snapshot: cannot serialize host-region pointer in register");
            goto cleanup;
        }
        SnapPtr sp;
        if (snap_classify_ptr(im, coro, p, &sp) && sp.kind != (uint8_t)SNAP_TGT_NULL) {
            SnapReloc r;
            r.dst_kind = (uint8_t)SNAP_DST_REG;
            r.dst_idx = 0u;
            r.dst_off = (uint64_t)(ri * sizeof(ZeusVmReg));
            r.target = sp;
            if (!reloc_vec_push(&relocs, &r)) { free(reg_is_ptr); st = ZEUS_ERR_OUT_OF_MEMORY; goto cleanup; }
            reg_copy[ri].ptr = NULL;
        } else if (reg_is_ptr != NULL && reg_is_ptr[ri] != 0u) {
            free(reg_is_ptr);
            st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG,
                          "coro snapshot: cannot serialize unmapped host pointer in live register");
            goto cleanup;
        }
    }
    free(reg_is_ptr);

    /* Scan init_args */
    const ZeusInterpFunc *entry_fn = &im->funcs[coro->func_idx];
    for (uint32_t ai = 0u; ai < coro->init_arg_count; ai++) {
        void *p = init_copy[ai].ptr;
        if (p == NULL) { continue; }
        bool expect_ptr = (ai < entry_fn->param_count && entry_fn->param_types[ai] == IR_PTR);
        if (snap_is_host_region_ptr(im, p)) {
            st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG,
                          "coro snapshot: cannot serialize host-region pointer in coroutine arg");
            goto cleanup;
        }
        SnapPtr sp;
        if (snap_classify_ptr(im, coro, p, &sp) && sp.kind != (uint8_t)SNAP_TGT_NULL) {
            SnapReloc r;
            r.dst_kind = (uint8_t)SNAP_DST_INIT_ARG;
            r.dst_idx = 0u;
            r.dst_off = (uint64_t)((size_t)ai * sizeof(ZeusVmReg));
            r.target = sp;
            if (!reloc_vec_push(&relocs, &r)) { st = ZEUS_ERR_OUT_OF_MEMORY; goto cleanup; }
            init_copy[ai].ptr = NULL;
        } else if (expect_ptr) {
            st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG,
                          "coro snapshot: cannot serialize unmapped host pointer in coroutine arg");
            goto cleanup;
        }
    }

    /* Scan stack, va, data, tls, and tracked heap allocations */
    if (!scan_buffer_ptrs(im, coro, stack_copy, coro->stack_top, (uint8_t)SNAP_DST_STACK, 0u, &relocs, im->diags) ||
        !scan_buffer_ptrs(im, coro, va_copy, coro->va_top, (uint8_t)SNAP_DST_VA, 0u, &relocs, im->diags) ||
        !scan_buffer_ptrs(im, coro, data_copy, im->data_size, (uint8_t)SNAP_DST_DATA, 0u, &relocs, im->diags) ||
        !scan_buffer_ptrs(im, coro, tls_copy, im->tls_size, (uint8_t)SNAP_DST_TLS, 0u, &relocs, im->diags)) {
        st = ZEUS_ERR_INVALID_ARG;
        goto cleanup;
    }
    /* Also catch any unaligned data_relocs in data/tls */
    for (uint32_t di = 0u; di < im->data_reloc_count; di++) {
        const ZeusInterpDataReloc *dr = &im->data_relocs[di];
        if ((dr->section == 1u || dr->section == 2u) && (dr->offset % sizeof(void *)) != 0u) {
            uint8_t *buf_c = (dr->section == 1u) ? data_copy : tls_copy;
            size_t bsz = (dr->section == 1u) ? im->data_size : im->tls_size;
            if (buf_c != NULL && dr->offset + sizeof(void *) <= bsz) {
                void *p = NULL;
                memcpy(&p, buf_c + dr->offset, sizeof(p));
                SnapPtr sp;
                if (p != NULL && snap_classify_ptr(im, coro, p, &sp) && sp.kind != (uint8_t)SNAP_TGT_NULL) {
                    SnapReloc r;
                    r.dst_kind = (dr->section == 1u) ? (uint8_t)SNAP_DST_DATA : (uint8_t)SNAP_DST_TLS;
                    r.dst_idx = 0u;
                    r.dst_off = dr->offset;
                    r.target = sp;
                    if (!reloc_vec_push(&relocs, &r)) { st = ZEUS_ERR_OUT_OF_MEMORY; goto cleanup; }
                    memset(buf_c + dr->offset, 0, sizeof(void *));
                }
            }
        }
    }
    for (size_t hi = 0u; hi < im->guest_alloc_count; hi++) {
        if (!scan_buffer_ptrs(im, coro, heap_copies[hi], im->guest_allocs[hi].size,
                              (uint8_t)SNAP_DST_HEAP, (uint32_t)hi, &relocs, im->diags)) {
            st = ZEUS_ERR_INVALID_ARG;
            goto cleanup;
        }
    }

    /* Count jmp_entries belonging to this coroutine */
    uint32_t jmp_cnt = 0u;
    for (uint32_t ji = 0u; ji < im->jmp_count; ji++) {
        if (im->jmp_entries[ji].coro == coro) { jmp_cnt++; }
    }

    /* 5. Serialize "ZSNP" binary payload */
    uint64_t fp[2];
    zeus_interp_module_fingerprint(im, fp);

    ZeusBuf out;
    zeus_buf_init(&out);
    bool ok = true;

    /* Fixed 144-byte header */
    ok = ok &&
         zeus_buf_push_bytes(&out, "ZSNP", 4u) &&
         zeus_buf_push_le16(&out, ZSNP_VERSION) &&
         zeus_buf_push_le16(&out, 0u) &&
         zeus_buf_push_u8(&out, (uint8_t)sizeof(void *)) &&
         zeus_buf_push_u8(&out, coro->step_paused ? 1u : 0u) &&
         zeus_buf_push_u8(&out, (uint8_t)coro->yield_ret_type) &&
         zeus_buf_push_u8(&out, (uint8_t)coro->yield_val.kind) &&
         zeus_buf_push_le32(&out, 0u) && /* total_size @12 */
         zeus_buf_push_le32(&out, 0u) && /* crc32 @16 */
         zeus_buf_push_le64(&out, fp[0]) &&
         zeus_buf_push_le64(&out, fp[1]) &&
         zeus_buf_push_le32(&out, coro->func_idx) &&
         zeus_buf_push_le32(&out, coro->init_arg_count) &&
         zeus_buf_push_le32(&out, coro->yield_dst_reg) &&
         zeus_buf_push_le32(&out, coro->frame_top) &&
         zeus_buf_push_le64(&out, yield_raw) &&
         write_snap_ptr(&out, &yield_ptr) &&
         zeus_buf_push_le64(&out, coro->step_limit) &&
         zeus_buf_push_le64(&out, coro->steps_executed) &&
         zeus_buf_push_le64(&out, (uint64_t)coro->stack_top) &&
         zeus_buf_push_le64(&out, (uint64_t)coro->reg_top) &&
         zeus_buf_push_le64(&out, (uint64_t)coro->va_top) &&
         zeus_buf_push_le64(&out, (uint64_t)im->data_size) &&
         zeus_buf_push_le64(&out, (uint64_t)im->tls_size) &&
         zeus_buf_push_le32(&out, coro->va_span_count) &&
         zeus_buf_push_le32(&out, jmp_cnt) &&
         zeus_buf_push_le32(&out, (uint32_t)im->guest_alloc_count) &&
         zeus_buf_push_le32(&out, (uint32_t)im->retained_rodata_count) &&
         zeus_buf_push_le32(&out, relocs.count);
    if (ok) { ZEUS_ASSERT(out.len == ZSNP_HEADER_SIZE); }

    /* Frames */
    for (uint32_t fi = 0u; fi < coro->frame_top && ok; fi++) {
        const ZeusInterpVmFrame *fr = &frames[fi];
        uint64_t inc_off = UINT64_MAX;
        if (fr->incoming_args != NULL && coro->reg_mem != NULL) {
            uintptr_t ia = (uintptr_t)fr->incoming_args;
            uintptr_t rb = (uintptr_t)coro->reg_mem;
            if (ia >= rb && (ia - rb) % sizeof(ZeusVmReg) == 0u) {
                inc_off = (uint64_t)((ia - rb) / sizeof(ZeusVmReg));
            }
        }
        uint64_t vp_off = UINT64_MAX;
        uint64_t ve_off = UINT64_MAX;
        if (fr->va_ptr != NULL && coro->va_mem != NULL) {
            vp_off = (uint64_t)((uintptr_t)fr->va_ptr - (uintptr_t)coro->va_mem);
            ve_off = (fr->va_end != NULL)
                         ? (uint64_t)((uintptr_t)fr->va_end - (uintptr_t)coro->va_mem)
                         : vp_off;
        }
        ok = zeus_buf_push_le32(&out, fr->func_idx) &&
             zeus_buf_push_le32(&out, fr->pc) &&
             zeus_buf_push_le32(&out, fr->call_dst_reg) &&
             zeus_buf_push_le32(&out, fr->saved_va_span_count) &&
             zeus_buf_push_le64(&out, fr->frame_id) &&
             zeus_buf_push_le64(&out, (uint64_t)fr->reg_base) &&
             zeus_buf_push_le64(&out, (uint64_t)fr->stack_base) &&
             zeus_buf_push_le64(&out, (uint64_t)fr->saved_stack_top) &&
             zeus_buf_push_le64(&out, (uint64_t)fr->saved_reg_top) &&
             zeus_buf_push_le64(&out, (uint64_t)fr->saved_va_top) &&
             zeus_buf_push_le64(&out, inc_off) &&
             zeus_buf_push_le32(&out, fr->incoming_argc) &&
             zeus_buf_push_le32(&out, 0u) &&
             zeus_buf_push_le64(&out, vp_off) &&
             zeus_buf_push_le64(&out, ve_off) &&
             write_snap_ptr(&out, &frame_ret_ptrs[fi]);
    }

    /* VA spans */
    for (uint32_t vi = 0u; vi < coro->va_span_count && ok; vi++) {
        uint64_t b_off = (coro->va_mem != NULL)
                             ? (uint64_t)((uintptr_t)coro->va_spans[vi].base - (uintptr_t)coro->va_mem)
                             : 0u;
        uint64_t e_off = (coro->va_mem != NULL)
                             ? (uint64_t)((uintptr_t)coro->va_spans[vi].end - (uintptr_t)coro->va_mem)
                             : 0u;
        ok = zeus_buf_push_le64(&out, b_off) && zeus_buf_push_le64(&out, e_off);
    }

    /* VM-private setjmp entries for this coroutine */
    for (uint32_t ji = 0u; ji < im->jmp_count && ok; ji++) {
        const ZeusInterpJmpEntry *je = &im->jmp_entries[ji];
        if (je->coro != coro) { continue; }
        ok = zeus_buf_push_le64(&out, je->handle) &&
             zeus_buf_push_le32(&out, je->frame_idx) &&
             zeus_buf_push_le32(&out, je->func_idx) &&
             zeus_buf_push_le64(&out, je->frame_id) &&
             zeus_buf_push_le32(&out, je->resume_pc) &&
             zeus_buf_push_le32(&out, je->dst_reg) &&
             zeus_buf_push_le64(&out, (uint64_t)je->stack_top) &&
             zeus_buf_push_le64(&out, (uint64_t)je->reg_top) &&
             zeus_buf_push_le64(&out, (uint64_t)je->va_top) &&
             zeus_buf_push_le32(&out, je->va_span_count) &&
             zeus_buf_push_le32(&out, 0u);
    }

    /* Raw register slice + init_args + stack + va + data + tls */
    if (ok && coro->reg_top > 0u) {
        for (size_t ri = 0u; ri < coro->reg_top && ok; ri++) {
            ok = zeus_buf_push_le64(&out, reg_copy[ri].u64[0]) &&
                 zeus_buf_push_le64(&out, reg_copy[ri].u64[1]);
        }
    }
    if (ok && coro->init_arg_count > 0u) {
        for (uint32_t ai = 0u; ai < coro->init_arg_count && ok; ai++) {
            ok = zeus_buf_push_le64(&out, init_copy[ai].u64[0]) &&
                 zeus_buf_push_le64(&out, init_copy[ai].u64[1]);
        }
    }
    if (ok && coro->stack_top > 0u) {
        ok = zeus_buf_push_bytes(&out, stack_copy, coro->stack_top);
    }
    if (ok && coro->va_top > 0u) {
        ok = zeus_buf_push_bytes(&out, va_copy, coro->va_top);
    }
    if (ok && im->data_size > 0u) {
        ok = zeus_buf_push_bytes(&out, data_copy, im->data_size);
    }
    if (ok && im->tls_size > 0u) {
        ok = zeus_buf_push_bytes(&out, tls_copy, im->tls_size);
    }

    /* Tracked guest heap allocations */
    for (size_t hi = 0u; hi < im->guest_alloc_count && ok; hi++) {
        size_t hsz = im->guest_allocs[hi].size;
        ok = zeus_buf_push_le64(&out, (uint64_t)hsz) &&
             zeus_buf_push_le64(&out, (uint64_t)im->guest_allocs[hi].charge);
        if (ok && hsz > 0u) {
            ok = zeus_buf_push_bytes(&out, heap_copies[hi], hsz);
        }
    }

    /* Retained rodata blobs */
    for (size_t ri = 0u; ri < im->retained_rodata_count && ok; ri++) {
        size_t rsz = im->retained_rodata[ri].size;
        ok = zeus_buf_push_le64(&out, (uint64_t)rsz);
        if (ok && rsz > 0u) {
            ok = zeus_buf_push_bytes(&out, im->retained_rodata[ri].ptr, rsz);
        }
    }

    /* Portable pointer relocation table */
    for (uint32_t ri = 0u; ri < relocs.count && ok; ri++) {
        const SnapReloc *r = &relocs.items[ri];
        ok = zeus_buf_push_u8(&out, r->dst_kind) &&
             zeus_buf_push_u8(&out, 0u) &&
             zeus_buf_push_le16(&out, 0u) &&
             zeus_buf_push_le32(&out, r->dst_idx) &&
             zeus_buf_push_le64(&out, r->dst_off) &&
             write_snap_ptr(&out, &r->target);
    }

    if (!ok || out.len > (size_t)UINT32_MAX) {
        zeus_buf_free(&out);
        st = ZEUS_ERR_OUT_OF_MEMORY;
        goto cleanup;
    }

    zeus_write_le32(out.data + 12u, (uint32_t)out.len);
    uint32_t crc = zeus_crc32(0u, out.data, 16u);
    crc = zeus_crc32(crc, out.data + 20u, out.len - 20u);
    zeus_write_le32(out.data + 16u, crc);

    *out_buf = out.data;
    *out_len = out.len;
    st = ZEUS_OK;

cleanup:
    free(frame_ret_ptrs);
    free(reg_copy);
    free(init_copy);
    free(stack_copy);
    free(va_copy);
    free(data_copy);
    free(tls_copy);
    if (heap_copies != NULL) {
        for (size_t i = 0u; i < im->guest_alloc_count; i++) {
            free(heap_copies[i]);
        }
        free(heap_copies);
    }
    free(relocs.items);
    return st;
}

/* =========================================================================
 * Zero-Trust Coroutine Snapshot Restore
 * ========================================================================= */

typedef struct SnapRd {
    const uint8_t *base;
    size_t pos;
    size_t end;
} SnapRd;

static bool srd_u8(SnapRd *r, uint8_t *o) {
    if (r->pos >= r->end) { return false; }
    *o = r->base[r->pos++];
    return true;
}
static bool srd_u16(SnapRd *r, uint16_t *o) {
    if (r->end - r->pos < 2u) { return false; }
    *o = zeus_read_le16(r->base + r->pos);
    r->pos += 2u;
    return true;
}
static bool srd_u32(SnapRd *r, uint32_t *o) {
    if (r->end - r->pos < 4u) { return false; }
    *o = zeus_read_le32(r->base + r->pos);
    r->pos += 4u;
    return true;
}
static bool srd_u64(SnapRd *r, uint64_t *o) {
    if (r->end - r->pos < 8u) { return false; }
    *o = zeus_read_le64(r->base + r->pos);
    r->pos += 8u;
    return true;
}
static bool srd_bytes(SnapRd *r, void *dst, size_t n) {
    if (n > r->end - r->pos) { return false; }
    if (n > 0u && dst != NULL) { memcpy(dst, r->base + r->pos, n); }
    r->pos += n;
    return true;
}
static bool srd_ptr(SnapRd *r, SnapPtr *p) {
    uint8_t p8 = 0u;
    uint16_t p16 = 0u;
    if (!srd_u8(r, &p->kind) || !srd_u8(r, &p8) || !srd_u16(r, &p16) ||
        !srd_u32(r, &p->idx) || !srd_u64(r, &p->off)) {
        return false;
    }
    return p->kind <= (uint8_t)SNAP_TGT_STDIO;
}

typedef struct RestoreEnv {
    const ZeusInterpModule *im;
    const ZeusInterpCoro *coro;
    uint8_t *new_data;
    uint8_t *new_tls;
    const ZeusInterpAlloc *new_heaps;
    size_t new_heap_cnt;
    const ZeusInterpAlloc *new_ret_ro;
    size_t new_ret_ro_cnt;
} RestoreEnv;

static bool resolve_snap_ptr(const RestoreEnv *env, const SnapPtr *sp, void **out_ptr) {
    *out_ptr = NULL;
    switch ((SnapTargetKind)sp->kind) {
        case SNAP_TGT_NULL:
            if (sp->idx != 0u || sp->off != 0u) { return false; }
            *out_ptr = NULL;
            return true;
        case SNAP_TGT_RODATA:
            if (sp->off > (uint64_t)env->im->rodata_size ||
                (env->im->rodata_mem == NULL && sp->off > 0u)) {
                return false;
            }
            *out_ptr = env->im->rodata_mem != NULL ? (env->im->rodata_mem + (size_t)sp->off) : NULL;
            return true;
        case SNAP_TGT_DATA:
            if (sp->off > (uint64_t)env->im->data_size ||
                (env->im->data_mem == NULL && sp->off > 0u)) {
                return false;
            }
            *out_ptr = env->im->data_mem != NULL ? (env->im->data_mem + (size_t)sp->off) : NULL;
            return true;
        case SNAP_TGT_TLS:
            if (sp->off > (uint64_t)env->im->tls_size ||
                (env->im->tls_mem == NULL && sp->off > 0u)) {
                return false;
            }
            *out_ptr = env->im->tls_mem != NULL ? (env->im->tls_mem + (size_t)sp->off) : NULL;
            return true;
        case SNAP_TGT_STACK:
            if (sp->off > (uint64_t)env->coro->stack_top || env->coro->stack_mem == NULL) {
                return false;
            }
            *out_ptr = env->coro->stack_mem + (size_t)sp->off;
            return true;
        case SNAP_TGT_VA:
            if (sp->off > (uint64_t)env->coro->va_top || env->coro->va_mem == NULL) {
                return false;
            }
            *out_ptr = env->coro->va_mem + (size_t)sp->off;
            return true;
        case SNAP_TGT_HEAP:
            if ((size_t)sp->idx >= env->new_heap_cnt) { return false; }
            if (sp->off > (uint64_t)env->new_heaps[sp->idx].size) { return false; }
            *out_ptr = (uint8_t *)env->new_heaps[sp->idx].ptr + (size_t)sp->off;
            return true;
        case SNAP_TGT_FN:
            if (sp->off != 0u || sp->idx >= env->im->func_count || env->im->fn_tags == NULL) {
                return false;
            }
            *out_ptr = &env->im->fn_tags[sp->idx];
            return true;
        case SNAP_TGT_BB:
            if (sp->off != 0u || sp->idx >= env->im->total_bb_tags || env->im->bb_tags == NULL) {
                return false;
            }
            *out_ptr = &env->im->bb_tags[sp->idx];
            return true;
        case SNAP_TGT_RETAINED_RO:
            if ((size_t)sp->idx >= env->new_ret_ro_cnt) { return false; }
            if (sp->off > (uint64_t)env->new_ret_ro[sp->idx].size) { return false; }
            *out_ptr = (uint8_t *)env->new_ret_ro[sp->idx].ptr + (size_t)sp->off;
            return true;
        case SNAP_TGT_STDIO: {
            if ((env->im->sandbox_flags & (ZEUS_SANDBOX_NO_IO | ZEUS_SANDBOX_NO_DEFAULT_LIBC)) != 0u) {
                return false;
            }
            if (sp->off != 0u) { return false; }
            const char *nm = (sp->idx == 0u) ? "stdin"
                           : (sp->idx == 1u) ? "stdout"
                           : (sp->idx == 2u) ? "stderr"
                                             : NULL;
            if (nm == NULL) { return false; }
            *out_ptr = zeus_interp_ffi_lookup_data_sym(nm);
            return *out_ptr != NULL;
        }
        default:
            return false;
    }
}

/* Verify that every typed pointer field in restored globals was either NULL or relocated */
static bool verify_typed_global_restored(const ZeusType *ty, const uint8_t *base,
                                         const uint8_t *reloc_bitmap, size_t off, size_t max_sz,
                                         uint32_t depth) {
    if (ty == NULL || depth > 24u) { return true; }
    if (ty->kind == TY_PTR) {
        if (off + sizeof(void *) <= max_sz) {
            void *p = NULL;
            memcpy(&p, base + off, sizeof(p));
            if (p != NULL && (reloc_bitmap == NULL || reloc_bitmap[off] == 0u)) {
                return false;
            }
        }
        return true;
    }
    if ((ty->kind == TY_ARRAY || ty->kind == TY_VECTOR) && ty->base != NULL && ty->base->size > 0u) {
        size_t esz = (size_t)ty->base->size;
        size_t cnt = (ty->array_len > 65536u) ? 65536u : (size_t)ty->array_len;
        for (size_t i = 0u; i < cnt && off + (i + 1u) * esz <= max_sz; i++) {
            if (!verify_typed_global_restored(ty->base, base, reloc_bitmap, off + i * esz,
                                              max_sz, depth + 1u)) {
                return false;
            }
        }
        return true;
    }
    if (ty->kind == TY_STRUCT) {
        for (const ZeusField *f = ty->fields; f != NULL; f = f->next) {
            if (f->bit_width != 0u || f->type == NULL) { continue; }
            if (!verify_typed_global_restored(f->type, base, reloc_bitmap,
                                              off + (size_t)f->offset, max_sz, depth + 1u)) {
                return false;
            }
        }
        return true;
    }
    return true;
}

ZeusStatus zeus_interp_vm_coro_restore(ZeusContext *ctx, ZeusInterpModule *im,
                                     const uint8_t *buf, size_t len,
                                     ZeusInterpCoro **out_coro) {
    if (im == NULL || (ctx == NULL && im->owner_vm_inst == NULL) ||
        buf == NULL || out_coro == NULL) {
        return ZEUS_ERR_INVALID_ARG;
    }
    *out_coro = NULL;

    if (im->frame_top > 0u || im->active_coro != NULL || zeus_interp_vm_has_active_coro(im)) {
        return snap_err(im->diags, ZEUS_ERR_INVALID_ARG,
                        "coro restore: cannot restore while execution or another coroutine is active");
    }
    for (const ZeusInterpCoro *c = im->coros_head; c != NULL; c = c->next) {
        if (c->state == ZEUS_CORO_READY || c->state == ZEUS_CORO_RUNNING ||
            c->state == ZEUS_CORO_SUSPENDED) {
            return snap_err(im->diags, ZEUS_ERR_INVALID_ARG,
                            "coro restore: cannot restore while another live coroutine exists");
        }
    }
    if (len < ZSNP_HEADER_SIZE) {
        return snap_err(im->diags, ZEUS_ERR_INVALID_ARG,
                        "coro restore: truncated snapshot header");
    }
    if (memcmp(buf, "ZSNP", 4u) != 0) {
        return snap_err(im->diags, ZEUS_ERR_INVALID_ARG,
                        "coro restore: bad magic (expected 'ZSNP')");
    }

    SnapRd rd = { buf, 4u, len };
    uint16_t ver = 0u, hflags = 0u;
    uint8_t ptr_sz = 0u, step_paused = 0u, y_ret_ty = 0u, y_val_kind = 0u;
    uint32_t total_sz = 0u, want_crc = 0u;
    uint64_t snap_fp[2] = {0u, 0u};
    uint32_t func_idx = 0u, init_arg_cnt = 0u, yield_dst_reg = 0u, frame_top = 0u;
    uint64_t yield_raw = 0u;
    SnapPtr yield_ptr;
    uint64_t step_limit = 0u, steps_exec = 0u;
    uint64_t stack_top = 0u, reg_top = 0u, va_top = 0u;
    uint64_t data_sz = 0u, tls_sz = 0u;
    uint32_t va_span_cnt = 0u, jmp_cnt = 0u, heap_cnt = 0u, ret_ro_cnt = 0u, reloc_cnt = 0u;

    if (!srd_u16(&rd, &ver) || !srd_u16(&rd, &hflags) ||
        !srd_u8(&rd, &ptr_sz) || !srd_u8(&rd, &step_paused) ||
        !srd_u8(&rd, &y_ret_ty) || !srd_u8(&rd, &y_val_kind) ||
        !srd_u32(&rd, &total_sz) || !srd_u32(&rd, &want_crc) ||
        !srd_u64(&rd, &snap_fp[0]) || !srd_u64(&rd, &snap_fp[1]) ||
        !srd_u32(&rd, &func_idx) || !srd_u32(&rd, &init_arg_cnt) ||
        !srd_u32(&rd, &yield_dst_reg) || !srd_u32(&rd, &frame_top) ||
        !srd_u64(&rd, &yield_raw) || !srd_ptr(&rd, &yield_ptr) ||
        !srd_u64(&rd, &step_limit) || !srd_u64(&rd, &steps_exec) ||
        !srd_u64(&rd, &stack_top) || !srd_u64(&rd, &reg_top) || !srd_u64(&rd, &va_top) ||
        !srd_u64(&rd, &data_sz) || !srd_u64(&rd, &tls_sz) ||
        !srd_u32(&rd, &va_span_cnt) || !srd_u32(&rd, &jmp_cnt) ||
        !srd_u32(&rd, &heap_cnt) || !srd_u32(&rd, &ret_ro_cnt) ||
        !srd_u32(&rd, &reloc_cnt)) {
        return snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: malformed header");
    }

    if (ver != ZSNP_VERSION || ptr_sz != (uint8_t)sizeof(void *) || (size_t)total_sz != len) {
        return snap_err(im->diags, ZEUS_ERR_INVALID_ARG,
                        "coro restore: incompatible version, pointer width, or length");
    }
    uint32_t got_crc = zeus_crc32(0u, buf, 16u);
    got_crc = zeus_crc32(got_crc, buf + 20u, len - 20u);
    if (got_crc != want_crc) {
        return snap_err(im->diags, ZEUS_ERR_INVALID_ARG,
                        "coro restore: CRC32 checksum mismatch");
    }

    uint64_t mod_fp[2];
    zeus_interp_module_fingerprint(im, mod_fp);
    if (snap_fp[0] != mod_fp[0] || snap_fp[1] != mod_fp[1]) {
        return snap_err(im->diags, ZEUS_ERR_INVALID_ARG,
                        "coro restore: module bytecode fingerprint mismatch");
    }

    if (data_sz != (uint64_t)im->data_size || tls_sz != (uint64_t)im->tls_size) {
        return snap_err(im->diags, ZEUS_ERR_INVALID_ARG,
                        "coro restore: module data/tls section size mismatch");
    }
    if (func_idx >= im->func_count || !im->funcs[func_idx].is_defined ||
        frame_top == 0u || frame_top > ZSNP_MAX_FRAMES ||
        y_ret_ty > (uint8_t)IR_V2F64 || y_val_kind > (uint8_t)ZEUS_VAL_PTR ||
        va_span_cnt > ZSNP_MAX_VA_SPANS || jmp_cnt > ZSNP_MAX_JMPS ||
        heap_cnt > ZSNP_MAX_HEAPS || ret_ro_cnt > ZSNP_MAX_RETAINED ||
        reloc_cnt > ZSNP_MAX_RELOCS ||
        stack_top > ZSNP_MAX_STACK || reg_top > ZSNP_MAX_REGS || va_top > ZSNP_MAX_VA ||
        init_arg_cnt > 4096u || steps_exec > (UINT64_MAX / 2u)) {
        return snap_err(im->diags, ZEUS_ERR_INVALID_ARG,
                        "coro restore: header counts/sizes invalid or out of bounds");
    }
    if ((uint64_t)im->jmp_count + (uint64_t)jmp_cnt > (uint64_t)ZEUS_INTERP_MAX_JMP_ENTRIES) {
        return snap_err(im->diags, ZEUS_ERR_LIMIT,
                        "coro restore: setjmp entry count exceeds VM limit");
    }
    if ((im->stack_limit > 0u && stack_top > (uint64_t)im->stack_limit) ||
        (im->reg_limit > 0u && reg_top > (uint64_t)im->reg_limit) ||
        (im->call_depth_limit > 0u && frame_top > im->call_depth_limit)) {
        return snap_err(im->diags, ZEUS_ERR_LIMIT,
                        "coro restore: snapshot exceeds configured VM limits");
    }

    /* Check minimum remaining payload bytes BEFORE allocating */
    size_t rem = rd.end - rd.pos;
    if ((uint64_t)frame_top * 96u > (uint64_t)rem ||
        (uint64_t)va_span_cnt * 16u > (uint64_t)rem ||
        (uint64_t)jmp_cnt * 64u > (uint64_t)rem ||
        reg_top * 16u > (uint64_t)rem ||
        (uint64_t)init_arg_cnt * 16u > (uint64_t)rem ||
        stack_top > (uint64_t)rem || va_top > (uint64_t)rem ||
        data_sz > (uint64_t)rem || tls_sz > (uint64_t)rem ||
        (uint64_t)reloc_cnt * 32u > (uint64_t)rem) {
        return snap_err(im->diags, ZEUS_ERR_INVALID_ARG,
                        "coro restore: snapshot payload truncated");
    }

    /* Allocate temporary restore objects (atomic: im untouched on any error!) */
    ZeusInterpCoro *coro = (ZeusInterpCoro *)calloc(1u, sizeof(ZeusInterpCoro));
    SnapPtr *frame_ret_ptrs = (SnapPtr *)calloc(frame_top, sizeof(SnapPtr));
    uint64_t *frame_inc_offs = (uint64_t *)calloc(frame_top, sizeof(uint64_t));
    uint64_t *frame_va_offs = (uint64_t *)calloc(frame_top, sizeof(uint64_t));
    uint64_t *frame_va_ends = (uint64_t *)calloc(frame_top, sizeof(uint64_t));
    ZeusInterpJmpEntry *new_jmps = jmp_cnt > 0u
                                      ? (ZeusInterpJmpEntry *)calloc(jmp_cnt, sizeof(ZeusInterpJmpEntry))
                                      : NULL;
    uint8_t *new_data = im->data_size > 0u ? (uint8_t *)calloc(1u, im->data_size) : NULL;
    uint8_t *new_tls = im->tls_size > 0u ? (uint8_t *)calloc(1u, im->tls_size) : NULL;
    ZeusInterpAlloc *new_heaps = heap_cnt > 0u
                                    ? (ZeusInterpAlloc *)calloc(heap_cnt, sizeof(ZeusInterpAlloc))
                                    : NULL;
    ZeusInterpAlloc *new_ret_ro = ret_ro_cnt > 0u
                                     ? (ZeusInterpAlloc *)calloc(ret_ro_cnt, sizeof(ZeusInterpAlloc))
                                     : NULL;
    uint8_t *reg_reloc_mark = reg_top > 0u ? (uint8_t *)calloc((size_t)reg_top, 1u) : NULL;
    uint8_t *init_reloc_mark = init_arg_cnt > 0u ? (uint8_t *)calloc(init_arg_cnt, 1u) : NULL;
    uint8_t *data_reloc_mark = im->data_size > 0u ? (uint8_t *)calloc(im->data_size, 1u) : NULL;
    uint8_t *tls_reloc_mark = im->tls_size > 0u ? (uint8_t *)calloc(im->tls_size, 1u) : NULL;
    size_t new_heap_alloced = 0u;
    size_t new_ret_alloced = 0u;
    size_t new_heap_used = 0u;
    ZeusStatus st = ZEUS_ERR_INVALID_ARG;

    if (coro == NULL || frame_ret_ptrs == NULL || frame_inc_offs == NULL ||
        frame_va_offs == NULL || frame_va_ends == NULL ||
        (jmp_cnt > 0u && new_jmps == NULL) ||
        (im->data_size > 0u && (new_data == NULL || data_reloc_mark == NULL)) ||
        (im->tls_size > 0u && (new_tls == NULL || tls_reloc_mark == NULL)) ||
        (heap_cnt > 0u && new_heaps == NULL) ||
        (ret_ro_cnt > 0u && new_ret_ro == NULL) ||
        (reg_top > 0u && reg_reloc_mark == NULL) ||
        (init_arg_cnt > 0u && init_reloc_mark == NULL)) {
        st = ZEUS_ERR_OUT_OF_MEMORY;
        goto fail;
    }

    if (!zeus_interp_vm_coro_alloc_buffers(im, coro, (size_t)stack_top, (size_t)reg_top,
                                          (size_t)va_top, frame_top)) {
        st = ZEUS_ERR_OUT_OF_MEMORY;
        goto fail;
    }
    coro->ctx = ctx;
    coro->im = im;
    coro->func_idx = func_idx;
    coro->state = ZEUS_CORO_SUSPENDED;
    coro->last_status = step_paused ? ZEUS_ERR_LIMIT : ZEUS_ERR_YIELDED;
    coro->step_paused = (step_paused != 0u);
    coro->restored_from_snapshot = true;
    coro->yield_dst_reg = yield_dst_reg;
    coro->yield_ret_type = (ZeusIrType)y_ret_ty;
    {
        uint64_t eff_step_limit = step_limit;
        if (im->step_limit > 0u && (eff_step_limit == 0u || eff_step_limit > im->step_limit)) {
            eff_step_limit = im->step_limit;
        }
        coro->step_limit = eff_step_limit;
    }
    coro->steps_executed = steps_exec;
    coro->stack_top = (size_t)stack_top;
    coro->reg_top = (size_t)reg_top;
    coro->va_top = (size_t)va_top;
    coro->frame_top = frame_top;
    coro->init_arg_count = init_arg_cnt;
    if (init_arg_cnt > 0u) {
        coro->init_args = (ZeusVmReg *)calloc(init_arg_cnt, sizeof(ZeusVmReg));
        if (coro->init_args == NULL) { st = ZEUS_ERR_OUT_OF_MEMORY; goto fail; }
    }

    /* Read & validate frames */
    ZeusInterpVmFrame *frames = (ZeusInterpVmFrame *)coro->frame_mem;
    for (uint32_t fi = 0u; fi < frame_top; fi++) {
        ZeusInterpVmFrame *fr = &frames[fi];
        uint64_t rb = 0u, sb = 0u, sst = 0u, srt = 0u, svt = 0u;
        uint32_t pad32 = 0u;
        if (!srd_u32(&rd, &fr->func_idx) || !srd_u32(&rd, &fr->pc) ||
            !srd_u32(&rd, &fr->call_dst_reg) || !srd_u32(&rd, &fr->saved_va_span_count) ||
            !srd_u64(&rd, &fr->frame_id) || !srd_u64(&rd, &rb) || !srd_u64(&rd, &sb) ||
            !srd_u64(&rd, &sst) || !srd_u64(&rd, &srt) || !srd_u64(&rd, &svt) ||
            !srd_u64(&rd, &frame_inc_offs[fi]) || !srd_u32(&rd, &fr->incoming_argc) ||
            !srd_u32(&rd, &pad32) || !srd_u64(&rd, &frame_va_offs[fi]) ||
            !srd_u64(&rd, &frame_va_ends[fi]) || !srd_ptr(&rd, &frame_ret_ptrs[fi])) {
            st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: malformed frame record");
            goto fail;
        }
        if (fr->func_idx >= im->func_count || !im->funcs[fr->func_idx].is_defined) {
            st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: invalid frame func_idx");
            goto fail;
        }
        if (fr->frame_id == 0u || fr->frame_id == UINT64_MAX) {
            st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: invalid frame_id");
            goto fail;
        }
        for (uint32_t fj = 0u; fj < fi; fj++) {
            if (frames[fj].frame_id == fr->frame_id) {
                st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: duplicate frame_id");
                goto fail;
            }
        }
        const ZeusInterpFunc *fn = &im->funcs[fr->func_idx];
        uint64_t rb_end = 0u, sb_end = 0u;
        if (fr->pc >= fn->code_count ||
            !zeus_add_u64(rb, (uint64_t)fn->reg_count, &rb_end) || rb_end > reg_top ||
            !zeus_add_u64(sb, (uint64_t)fn->frame_size, &sb_end) || sb_end > stack_top ||
            sst > stack_top || srt > reg_top || svt > va_top ||
            fr->saved_va_span_count > va_span_cnt) {
            st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: frame bounds out of range");
            goto fail;
        }
        if (fi == 0u) {
            if (fr->func_idx != func_idx ||
                sst != 0u || srt != 0u || svt != 0u || fr->saved_va_span_count != 0u ||
                rb != (uint64_t)init_arg_cnt || fr->incoming_argc != init_arg_cnt ||
                frame_ret_ptrs[0].kind != (uint8_t)SNAP_TGT_NULL ||
                frame_va_offs[0] != UINT64_MAX) {
                st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: invalid root frame state");
                goto fail;
            }
            if ((init_arg_cnt > 0u && frame_inc_offs[0] != 0u) ||
                (init_arg_cnt == 0u && frame_inc_offs[0] != UINT64_MAX)) {
                st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: invalid root incoming_args");
                goto fail;
            }
        } else {
            const ZeusInterpVmFrame *pfr = &frames[fi - 1u];
            const ZeusInterpFunc *pfn = &im->funcs[pfr->func_idx];
            if (pfr->pc == 0u || pfr->pc >= pfn->code_count ||
                pfn->code[pfr->pc - 1u].op != (uint8_t)BC_CALL ||
                pfn->code[pfr->pc - 1u].a >= pfn->call_count) {
                st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: caller PC not after BC_CALL");
                goto fail;
            }
            const ZeusBcInst *cins = &pfn->code[pfr->pc - 1u];
            const ZeusBcCallSite *ccs = &pfn->calls[cins->a];
            if (ccs->direct_fn_idx >= 0) {
                if (fr->func_idx != (uint32_t)ccs->direct_fn_idx) {
                    st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: callee func_idx mismatch");
                    goto fail;
                }
            } else if (ccs->indirect_reg == ZEUS_IR_NONE) {
                st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: host call cannot push VM frame");
                goto fail;
            }
            uint32_t want_dst = (cins->type != (uint8_t)IR_VOID) ? cins->dst : ZEUS_IR_NONE;
            if (fr->call_dst_reg != want_dst || fr->incoming_argc != ccs->arg_count) {
                st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: frame call metadata mismatch");
                goto fail;
            }
            if (ccs->ret_ptr_reg == ZEUS_IR_NONE && frame_ret_ptrs[fi].kind != (uint8_t)SNAP_TGT_NULL) {
                st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: unexpected ret_agg_ptr");
                goto fail;
            }
            /* Exact non-overlapping monotonic register, stack, and VA slice invariants */
            uint64_t prev_reg_end = (uint64_t)pfr->reg_base + (uint64_t)pfn->reg_count;
            uint64_t prev_stk_end = (uint64_t)pfr->stack_base + (uint64_t)pfn->frame_size;
            uint64_t want_rb = 0u;
            if (srt != prev_reg_end ||
                !zeus_add_u64(srt, (uint64_t)fr->incoming_argc, &want_rb) || rb != want_rb ||
                sst < prev_stk_end || sb < sst ||
                svt < (uint64_t)pfr->saved_va_top ||
                fr->saved_va_span_count < pfr->saved_va_span_count) {
                st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: overlapping or non-monotonic frames");
                goto fail;
            }
            if (frame_va_ends[fi - 1u] != UINT64_MAX && svt < frame_va_ends[fi - 1u]) {
                st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: non-monotonic frame VA top");
                goto fail;
            }
            if ((fr->incoming_argc > 0u && frame_inc_offs[fi] != srt) ||
                (fr->incoming_argc == 0u && frame_inc_offs[fi] != UINT64_MAX)) {
                st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: frame incoming_args misaligned");
                goto fail;
            }
            if (frame_va_offs[fi] != UINT64_MAX && frame_va_offs[fi] < svt) {
                st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: frame va_ptr precedes saved_va_top");
                goto fail;
            }
        }
        fr->reg_base = (size_t)rb;
        fr->stack_base = (size_t)sb;
        fr->saved_stack_top = (size_t)sst;
        fr->saved_reg_top = (size_t)srt;
        fr->saved_va_top = (size_t)svt;
        if (frame_inc_offs[fi] != UINT64_MAX) {
            uint64_t inc_end = 0u;
            if (!zeus_add_u64(frame_inc_offs[fi], (uint64_t)fr->incoming_argc, &inc_end) ||
                inc_end > reg_top) {
                st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: incoming_args range OOB");
                goto fail;
            }
            fr->incoming_args = coro->reg_mem + (size_t)frame_inc_offs[fi];
        } else if (fr->incoming_argc != 0u) {
            st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: non-zero incoming_argc with NULL ptr");
            goto fail;
        }
        if (frame_va_offs[fi] != UINT64_MAX) {
            if (frame_va_offs[fi] > frame_va_ends[fi] || frame_va_ends[fi] > va_top ||
                coro->va_mem == NULL) {
                st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: frame va range OOB");
                goto fail;
            }
            fr->va_ptr = coro->va_mem + (size_t)frame_va_offs[fi];
            fr->va_end = coro->va_mem + (size_t)frame_va_ends[fi];
        }
    }

    /* Validate top frame suspension point & exact reg_top */
    {
        const ZeusInterpVmFrame *top_fr = &frames[frame_top - 1u];
        const ZeusInterpFunc *top_fn = &im->funcs[top_fr->func_idx];
        if ((uint64_t)top_fr->reg_base + (uint64_t)top_fn->reg_count != reg_top) {
            st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: top frame reg_top mismatch");
            goto fail;
        }
        if (!coro->step_paused) {
            if (top_fr->pc == 0u || top_fr->pc >= top_fn->code_count ||
                top_fn->code[top_fr->pc - 1u].op != (uint8_t)BC_CALL ||
                top_fn->code[top_fr->pc - 1u].a >= top_fn->call_count) {
                st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: yield PC not after BC_CALL");
                goto fail;
            }
            const ZeusBcInst *yins = &top_fn->code[top_fr->pc - 1u];
            const ZeusBcCallSite *ycs = &top_fn->calls[yins->a];
            uint32_t want_ydst = (yins->type != (uint8_t)IR_VOID) ? yins->dst : ZEUS_IR_NONE;
            if (ycs->direct_fn_idx >= 0 ||
                coro->yield_ret_type != (ZeusIrType)yins->type ||
                coro->yield_dst_reg != want_ydst) {
                st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: yield site metadata mismatch");
                goto fail;
            }
        } else {
            if (!is_step_pause_op(top_fn->code[top_fr->pc].op)) {
                st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: invalid step-pause PC");
                goto fail;
            }
        }
    }

    /* Read & validate VA spans */
    if (va_span_cnt > 0u) {
        coro->va_spans = (ZeusInterpVaSpan *)calloc(va_span_cnt, sizeof(ZeusInterpVaSpan));
        if (coro->va_spans == NULL) { st = ZEUS_ERR_OUT_OF_MEMORY; goto fail; }
        coro->va_span_cap = va_span_cnt;
        coro->va_span_count = va_span_cnt;
        for (uint32_t vi = 0u; vi < va_span_cnt; vi++) {
            uint64_t bo = 0u, eo = 0u;
            if (!srd_u64(&rd, &bo) || !srd_u64(&rd, &eo) ||
                bo > eo || eo > va_top || coro->va_mem == NULL) {
                st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: invalid va_span");
                goto fail;
            }
            coro->va_spans[vi].base = coro->va_mem + (size_t)bo;
            coro->va_spans[vi].end = coro->va_mem + (size_t)eo;
        }
    }

    /* Read & validate setjmp entries */
    for (uint32_t ji = 0u; ji < jmp_cnt; ji++) {
        ZeusInterpJmpEntry *je = &new_jmps[ji];
        uint64_t jst = 0u, jrt = 0u, jvt = 0u;
        uint32_t pad32 = 0u;
        if (!srd_u64(&rd, &je->handle) || !srd_u32(&rd, &je->frame_idx) ||
            !srd_u32(&rd, &je->func_idx) || !srd_u64(&rd, &je->frame_id) ||
            !srd_u32(&rd, &je->resume_pc) || !srd_u32(&rd, &je->dst_reg) ||
            !srd_u64(&rd, &jst) || !srd_u64(&rd, &jrt) || !srd_u64(&rd, &jvt) ||
            !srd_u32(&rd, &je->va_span_count) || !srd_u32(&rd, &pad32)) {
            st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: malformed jmp_entry");
            goto fail;
        }
        if (je->handle == 0u || je->handle == UINT64_MAX || je->frame_idx >= frame_top ||
            frames[je->frame_idx].frame_id != je->frame_id ||
            frames[je->frame_idx].func_idx != je->func_idx ||
            je->func_idx >= im->func_count ||
            je->resume_pc == 0u || je->resume_pc >= im->funcs[je->func_idx].code_count ||
            jst > stack_top || jrt > reg_top || jvt > va_top ||
            je->va_span_count > va_span_cnt) {
            st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: invalid jmp_entry bounds");
            goto fail;
        }
        for (uint32_t jj = 0u; jj < ji; jj++) {
            if (new_jmps[jj].handle == je->handle) {
                st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: duplicate jmp_entry handle");
                goto fail;
            }
        }
        for (uint32_t jj = 0u; jj < im->jmp_count; jj++) {
            if (im->jmp_entries[jj].handle == je->handle) {
                st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: colliding jmp_entry handle");
                goto fail;
            }
        }
        {
            const ZeusInterpVmFrame *tfr = &frames[je->frame_idx];
            const ZeusInterpFunc *tfn = &im->funcs[je->func_idx];
            const ZeusBcInst *jins = &tfn->code[je->resume_pc - 1u];
            if (jins->op != (uint8_t)BC_CALL || jins->a >= tfn->call_count ||
                tfn->calls[jins->a].direct_fn_idx >= 0) {
                st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: jmp_entry PC not after host BC_CALL");
                goto fail;
            }
            uint32_t want_jdst = (jins->type != (uint8_t)IR_VOID) ? jins->dst : ZEUS_IR_NONE;
            if (je->dst_reg != want_jdst ||
                jrt != (uint64_t)tfr->reg_base + (uint64_t)tfn->reg_count ||
                jst < (uint64_t)tfr->stack_base + (uint64_t)tfn->frame_size ||
                jvt < (uint64_t)tfr->saved_va_top ||
                je->va_span_count < tfr->saved_va_span_count) {
                st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: jmp_entry tops inconsistent with frame");
                goto fail;
            }
            if (je->frame_idx + 1u < frame_top) {
                const ZeusInterpVmFrame *nfr = &frames[je->frame_idx + 1u];
                if (jst > (uint64_t)nfr->saved_stack_top ||
                    jvt > (uint64_t)nfr->saved_va_top ||
                    je->va_span_count > nfr->saved_va_span_count) {
                    st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: jmp_entry tops exceed child frame");
                    goto fail;
                }
            }
        }
        je->coro = coro;
        je->stack_top = (size_t)jst;
        je->reg_top = (size_t)jrt;
        je->va_top = (size_t)jvt;
    }

    /* Read registers, init_args, stack, va, data, tls */
    for (size_t ri = 0u; ri < (size_t)reg_top; ri++) {
        if (!srd_u64(&rd, &coro->reg_mem[ri].u64[0]) ||
            !srd_u64(&rd, &coro->reg_mem[ri].u64[1])) {
            st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: truncated registers");
            goto fail;
        }
    }
    for (uint32_t ai = 0u; ai < init_arg_cnt; ai++) {
        if (!srd_u64(&rd, &coro->init_args[ai].u64[0]) ||
            !srd_u64(&rd, &coro->init_args[ai].u64[1])) {
            st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: truncated init_args");
            goto fail;
        }
    }
    if (stack_top > 0u && !srd_bytes(&rd, coro->stack_mem, (size_t)stack_top)) {
        st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: truncated stack");
        goto fail;
    }
    if (va_top > 0u && !srd_bytes(&rd, coro->va_mem, (size_t)va_top)) {
        st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: truncated va buffer");
        goto fail;
    }
    if (im->data_size > 0u && !srd_bytes(&rd, new_data, im->data_size)) {
        st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: truncated data section");
        goto fail;
    }
    if (im->tls_size > 0u && !srd_bytes(&rd, new_tls, im->tls_size)) {
        st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: truncated tls section");
        goto fail;
    }

    /* Read & allocate tracked guest heap blocks */
    for (uint32_t hi = 0u; hi < heap_cnt; hi++) {
        uint64_t hsz = 0u, hchg = 0u;
        if (!srd_u64(&rd, &hsz) || !srd_u64(&rd, &hchg) || hsz > (uint64_t)(rd.end - rd.pos)) {
            st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: malformed heap block");
            goto fail;
        }
        size_t charge = (hsz > 32u) ? (size_t)hsz : 32u;
        size_t next_used = 0u;
        if (!zeus_add_size(new_heap_used, charge, &next_used) ||
            (im->heap_limit > 0u && next_used > im->heap_limit)) {
            st = snap_err(im->diags, ZEUS_ERR_LIMIT, "coro restore: guest heap exceeds heap limit");
            goto fail;
        }
        void *hp = calloc(1u, hsz > 0u ? (size_t)hsz : 1u);
        if (hp == NULL) { st = ZEUS_ERR_OUT_OF_MEMORY; goto fail; }
        if (hsz > 0u && !srd_bytes(&rd, hp, (size_t)hsz)) {
            free(hp);
            st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: truncated heap block");
            goto fail;
        }
        new_heaps[hi].ptr = hp;
        new_heaps[hi].size = (size_t)hsz;
        new_heaps[hi].charge = charge;
        new_heap_alloced++;
        new_heap_used = next_used;
    }

    /* Read & allocate retained rodata blobs (charged against im->heap_limit) */
    size_t total_mem_used = new_heap_used;
    for (uint32_t ri = 0u; ri < ret_ro_cnt; ri++) {
        uint64_t rsz = 0u;
        if (!srd_u64(&rd, &rsz) || rsz == 0u || rsz > (uint64_t)(rd.end - rd.pos) ||
            rsz > (uint64_t)SIZE_MAX) {
            st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: malformed retained rodata");
            goto fail;
        }
        size_t rcharge = (rsz > 32u) ? (size_t)rsz : 32u;
        size_t next_total = 0u;
        if (!zeus_add_size(total_mem_used, rcharge, &next_total) ||
            (im->heap_limit > 0u && next_total > im->heap_limit)) {
            st = snap_err(im->diags, ZEUS_ERR_LIMIT, "coro restore: retained rodata exceeds heap limit");
            goto fail;
        }
        void *rp = malloc((size_t)rsz);
        if (rp == NULL) { st = ZEUS_ERR_OUT_OF_MEMORY; goto fail; }
        if (!srd_bytes(&rd, rp, (size_t)rsz)) {
            free(rp);
            st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: truncated retained rodata");
            goto fail;
        }
        new_ret_ro[ri].ptr = rp;
        new_ret_ro[ri].size = (size_t)rsz;
        new_ret_ro[ri].charge = rcharge;
        new_ret_alloced++;
        total_mem_used = next_total;
    }

    /* Rehydrate yield_val and frame ret_agg_ptrs strictly from validated SnapPtrs */
    RestoreEnv renv;
    renv.im = im;
    renv.coro = coro;
    renv.new_data = new_data;
    renv.new_tls = new_tls;
    renv.new_heaps = new_heaps;
    renv.new_heap_cnt = heap_cnt;
    renv.new_ret_ro = new_ret_ro;
    renv.new_ret_ro_cnt = ret_ro_cnt;

    coro->yield_val = zeus_val_void();
    switch ((ZeusValKind)y_val_kind) {
        case ZEUS_VAL_VOID: coro->yield_val = zeus_val_void(); break;
        case ZEUS_VAL_I64:  coro->yield_val = zeus_val_i64((int64_t)yield_raw); break;
        case ZEUS_VAL_U64:  coro->yield_val = zeus_val_u64(yield_raw); break;
        case ZEUS_VAL_F32:  coro->yield_val = zeus_val_f32(zeus_u32_to_f32((uint32_t)yield_raw)); break;
        case ZEUS_VAL_F64:  coro->yield_val = zeus_val_f64(zeus_u64_to_f64(yield_raw)); break;
        case ZEUS_VAL_PTR: {
            if (yield_raw != 0u) {
                st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG,
                              "coro restore: raw unvalidated host pointer in yield value");
                goto fail;
            }
            void *yp = NULL;
            if (!resolve_snap_ptr(&renv, &yield_ptr, &yp)) {
                st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG,
                              "coro restore: invalid pointer relocation in yield value");
                goto fail;
            }
            coro->yield_val = zeus_val_ptr(yp);
            break;
        }
        default:
            st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: invalid yield value kind");
            goto fail;
    }

    for (uint32_t fi = 0u; fi < frame_top; fi++) {
        void *rp = NULL;
        if (!resolve_snap_ptr(&renv, &frame_ret_ptrs[fi], &rp)) {
            st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG,
                          "coro restore: invalid ret_agg_ptr relocation");
            goto fail;
        }
        frames[fi].ret_agg_ptr = rp;
    }

    /* Read, validate, and apply all portable pointer relocations */
    for (uint32_t ri = 0u; ri < reloc_cnt; ri++) {
        uint8_t dk = 0u, p8 = 0u;
        uint16_t p16 = 0u;
        uint32_t di = 0u;
        uint64_t doff = 0u;
        SnapPtr tgt;
        if (!srd_u8(&rd, &dk) || !srd_u8(&rd, &p8) || !srd_u16(&rd, &p16) ||
            !srd_u32(&rd, &di) || !srd_u64(&rd, &doff) || !srd_ptr(&rd, &tgt)) {
            st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: malformed relocation record");
            goto fail;
        }
        void *resolved = NULL;
        if (!resolve_snap_ptr(&renv, &tgt, &resolved)) {
            st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: invalid relocation target");
            goto fail;
        }
        uint64_t dend = 0u;
        if (!zeus_add_u64(doff, (uint64_t)sizeof(void *), &dend)) {
            st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: relocation offset overflow");
            goto fail;
        }
        switch ((SnapDstKind)dk) {
            case SNAP_DST_REG:
                if (di != 0u || (doff % sizeof(ZeusVmReg)) != 0u ||
                    (doff / sizeof(ZeusVmReg)) >= reg_top) {
                    st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: REG reloc OOB");
                    goto fail;
                }
                coro->reg_mem[(size_t)(doff / sizeof(ZeusVmReg))].ptr = resolved;
                reg_reloc_mark[(size_t)(doff / sizeof(ZeusVmReg))] = 1u;
                break;
            case SNAP_DST_INIT_ARG:
                if (di != 0u || (doff % sizeof(ZeusVmReg)) != 0u ||
                    (doff / sizeof(ZeusVmReg)) >= (uint64_t)init_arg_cnt) {
                    st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: INIT_ARG reloc OOB");
                    goto fail;
                }
                coro->init_args[(size_t)(doff / sizeof(ZeusVmReg))].ptr = resolved;
                init_reloc_mark[(size_t)(doff / sizeof(ZeusVmReg))] = 1u;
                break;
            case SNAP_DST_STACK:
                if (di != 0u || dend > stack_top) {
                    st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: STACK reloc OOB");
                    goto fail;
                }
                memcpy(coro->stack_mem + (size_t)doff, &resolved, sizeof(resolved));
                break;
            case SNAP_DST_VA:
                if (di != 0u || dend > va_top || coro->va_mem == NULL) {
                    st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: VA reloc OOB");
                    goto fail;
                }
                memcpy(coro->va_mem + (size_t)doff, &resolved, sizeof(resolved));
                break;
            case SNAP_DST_DATA:
                if (di != 0u || dend > (uint64_t)im->data_size || new_data == NULL) {
                    st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: DATA reloc OOB");
                    goto fail;
                }
                memcpy(new_data + (size_t)doff, &resolved, sizeof(resolved));
                data_reloc_mark[(size_t)doff] = 1u;
                break;
            case SNAP_DST_TLS:
                if (di != 0u || dend > (uint64_t)im->tls_size || new_tls == NULL) {
                    st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: TLS reloc OOB");
                    goto fail;
                }
                memcpy(new_tls + (size_t)doff, &resolved, sizeof(resolved));
                tls_reloc_mark[(size_t)doff] = 1u;
                break;
            case SNAP_DST_HEAP:
                if (di >= heap_cnt || dend > (uint64_t)new_heaps[di].size) {
                    st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: HEAP reloc OOB");
                    goto fail;
                }
                memcpy((uint8_t *)new_heaps[di].ptr + (size_t)doff, &resolved, sizeof(resolved));
                break;
            default:
                st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: unknown relocation dst kind");
                goto fail;
        }
    }

    if (rd.pos != rd.end) {
        st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG, "coro restore: trailing bytes in snapshot");
        goto fail;
    }

    /* Anti-smuggling gate: reject any non-NULL pointer-typed register, init_arg, or typed global
     * that was NOT explicitly rehydrated by a validated relocation record! */
    if (reg_top > 0u) {
        uint8_t *reg_is_ptr = (uint8_t *)calloc((size_t)reg_top, 1u);
        if (reg_is_ptr == NULL) { st = ZEUS_ERR_OUT_OF_MEMORY; goto fail; }
        for (uint32_t fi = 0u; fi < frame_top; fi++) {
            const ZeusInterpVmFrame *fr = &frames[fi];
            const ZeusInterpFunc *fn = &im->funcs[fr->func_idx];
            if (fn->reg_count > 0u) {
                mark_func_ptr_regs(fn, reg_is_ptr + fr->reg_base);
            }
            if (frame_inc_offs[fi] != UINT64_MAX) {
                for (uint32_t ai = 0u; ai < fr->incoming_argc && ai < fn->param_count; ai++) {
                    if (fn->param_types[ai] == IR_PTR) {
                        reg_is_ptr[(size_t)frame_inc_offs[fi] + ai] = 1u;
                    }
                }
            }
        }
        for (size_t ri = 0u; ri < (size_t)reg_top; ri++) {
            if (reg_is_ptr[ri] != 0u && coro->reg_mem[ri].ptr != NULL &&
                reg_reloc_mark[ri] == 0u) {
                free(reg_is_ptr);
                st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG,
                              "coro restore: raw unvalidated host pointer in live register");
                goto fail;
            }
        }
        free(reg_is_ptr);
    }

    {
        const ZeusInterpFunc *efn = &im->funcs[func_idx];
        for (uint32_t ai = 0u; ai < init_arg_cnt && ai < efn->param_count; ai++) {
            if (efn->param_types[ai] == IR_PTR && coro->init_args[ai].ptr != NULL &&
                init_reloc_mark[ai] == 0u) {
                st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG,
                              "coro restore: raw unvalidated host pointer in coroutine arg");
                goto fail;
            }
        }
    }

    for (uint32_t gi = 0u; gi < im->global_count; gi++) {
        const ZeusInterpGlobalDesc *gd = &im->globals[gi];
        if (gd->c_type == NULL || gd->addr == NULL || gd->size == 0u) { continue; }
        const uint8_t *sec_orig = gd->is_tls ? im->tls_mem : im->data_mem;
        const uint8_t *sec_new = gd->is_tls ? new_tls : new_data;
        const uint8_t *sec_mark = gd->is_tls ? tls_reloc_mark : data_reloc_mark;
        size_t sec_sz = gd->is_tls ? im->tls_size : im->data_size;
        if (sec_orig != NULL && sec_new != NULL &&
            (uintptr_t)gd->addr >= (uintptr_t)sec_orig &&
            (uintptr_t)gd->addr + gd->size <= (uintptr_t)sec_orig + sec_sz) {
            size_t goff = (size_t)((uintptr_t)gd->addr - (uintptr_t)sec_orig);
            if (!verify_typed_global_restored(gd->c_type, sec_new + goff,
                                              sec_mark != NULL ? (sec_mark + goff) : NULL,
                                              0u, gd->size, 0u)) {
                st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG,
                              "coro restore: raw unvalidated host pointer in global variable");
                goto fail;
            }
        }
    }

    /* Also check known pointer slots from .zbc data_relocs[] (when gd->c_type == NULL) */
    for (uint32_t di = 0u; di < im->data_reloc_count; di++) {
        const ZeusInterpDataReloc *dr = &im->data_relocs[di];
        if (dr->section != 1u && dr->section != 2u) { continue; }
        const uint8_t *sec_new = (dr->section == 1u) ? new_data : new_tls;
        const uint8_t *sec_mark = (dr->section == 1u) ? data_reloc_mark : tls_reloc_mark;
        size_t sec_sz = (dr->section == 1u) ? im->data_size : im->tls_size;
        if (sec_new != NULL && dr->offset + sizeof(void *) <= sec_sz) {
            void *p = NULL;
            memcpy(&p, sec_new + (size_t)dr->offset, sizeof(p));
            if (p != NULL && (sec_mark == NULL || sec_mark[(size_t)dr->offset] == 0u)) {
                st = snap_err(im->diags, ZEUS_ERR_INVALID_ARG,
                              "coro restore: raw unvalidated host pointer in relocated global slot");
                goto fail;
            }
        }
    }

    /* Pre-reserve jmp_entries capacity BEFORE atomic commit so registration cannot fail */
    if (jmp_cnt > 0u) {
        uint32_t need_jmps = im->jmp_count + jmp_cnt;
        if (need_jmps > im->jmp_cap) {
            ZeusInterpJmpEntry *ne = (ZeusInterpJmpEntry *)zeus_realloc_array(
                im->jmp_entries, (size_t)need_jmps, sizeof(ZeusInterpJmpEntry));
            if (ne == NULL) { st = ZEUS_ERR_OUT_OF_MEMORY; goto fail; }
            im->jmp_entries = ne;
            im->jmp_cap = need_jmps;
        }
    }

    /* Atomic commit into `im` */
    if (im->data_size > 0u) { memcpy(im->data_mem, new_data, im->data_size); }
    if (im->tls_size > 0u) { memcpy(im->tls_mem, new_tls, im->tls_size); }

    if (im->guest_allocs != NULL) {
        for (size_t i = 0u; i < im->guest_alloc_count; i++) {
            free(im->guest_allocs[i].ptr);
        }
        free(im->guest_allocs);
    }
    im->guest_allocs = new_heaps;
    im->guest_alloc_count = heap_cnt;
    im->guest_alloc_cap = heap_cnt;
    im->guest_heap_used = new_heap_used;
    new_heaps = NULL;

    if (im->retained_rodata != NULL) {
        for (size_t i = 0u; i < im->retained_rodata_count; i++) {
            free(im->retained_rodata[i].ptr);
        }
        free(im->retained_rodata);
    }
    im->retained_rodata = new_ret_ro;
    im->retained_rodata_count = ret_ro_cnt;
    im->retained_rodata_cap = ret_ro_cnt;
    new_ret_ro = NULL;

    for (uint32_t fi = 0u; fi < frame_top; fi++) {
        if (frames[fi].frame_id > im->next_frame_id) {
            im->next_frame_id = frames[fi].frame_id;
        }
    }
    for (uint32_t ji = 0u; ji < jmp_cnt; ji++) {
        if (new_jmps[ji].handle > im->next_jmp_handle) {
            im->next_jmp_handle = new_jmps[ji].handle;
        }
        bool reg_ok = zeus_interp_vm_jmp_register(im, &new_jmps[ji]);
        ZEUS_ASSERT(reg_ok);
    }

    zeus_interp_vm_link_coro(im, coro);

    free(frame_ret_ptrs);
    free(frame_inc_offs);
    free(frame_va_offs);
    free(frame_va_ends);
    free(new_jmps);
    free(new_data);
    free(new_tls);
    free(reg_reloc_mark);
    free(init_reloc_mark);
    free(data_reloc_mark);
    free(tls_reloc_mark);

    *out_coro = coro;
    return ZEUS_OK;

fail:
    free(frame_ret_ptrs);
    free(frame_inc_offs);
    free(frame_va_offs);
    free(frame_va_ends);
    free(new_jmps);
    free(new_data);
    free(new_tls);
    free(reg_reloc_mark);
    free(init_reloc_mark);
    free(data_reloc_mark);
    free(tls_reloc_mark);
    if (new_heaps != NULL) {
        for (size_t i = 0u; i < new_heap_alloced; i++) { free(new_heaps[i].ptr); }
        free(new_heaps);
    }
    if (new_ret_ro != NULL) {
        for (size_t i = 0u; i < new_ret_alloced; i++) { free(new_ret_ro[i].ptr); }
        free(new_ret_ro);
    }
    if (coro != NULL) {
        coro->im = NULL;
        coro->state = ZEUS_CORO_FAULTED;
        zeus_interp_vm_coro_free(coro);
    }
    return st;
}
