#include "interp/interp.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

#define ZEUS_INTERP_DEFAULT_STACK_CAP (4u * 1024u * 1024u)
#define ZEUS_INTERP_DEFAULT_REG_CAP   (256u * 1024u)
#define ZEUS_INTERP_DEFAULT_VA_CAP    (64u * 1024u)
#define ZEUS_INTERP_MAX_CALL_DEPTH    1024u
#define ZEUS_INTERP_CORO_STACK_CAP    (1024u * 1024u)
#define ZEUS_INTERP_CORO_REG_CAP      (64u * 1024u)
#define ZEUS_INTERP_JMP_MAGIC         UINT64_C(0x4D43435F4A4D5031)

void zeus_interp_init(ZeusInterpModule *im) {
    if (im == NULL) { return; }
    memset(im, 0, sizeof(*im));
}

void zeus_interp_free(ZeusInterpModule *im) {
    if (im == NULL) { return; }
    zeus_interp_vm_detach_all_coros(im);
    bool shared = im->shared_program;
    if (!shared || im->owns_rodata) {
        free(im->rodata_raw);
    }
    free(im->data_raw);
    free(im->tls_raw);
    free(im->inst_ptr_pools);
    free(im->inst_ptr_slab);
    if (!shared) {
        free(im->fn_tags);
        free(im->bb_tags);
        free(im->syms);
        free(im->globals);
    }
    if (im->retained_rodata != NULL) {
        for (size_t i = 0u; i < im->retained_rodata_count; i++) {
            free(im->retained_rodata[i].ptr);
        }
        free(im->retained_rodata);
    }
    free(im->stack_raw);
    free(im->reg_mem);
    free(im->va_mem);
    free(im->frame_mem);
    free(im->jmp_entries);
    free(im->va_spans);
    free(im->atexit_fns);
    if (im->guest_allocs != NULL) {
        for (size_t i = 0u; i < im->guest_alloc_count; i++) {
            free(im->guest_allocs[i].ptr);
        }
        free(im->guest_allocs);
    }
    if (im->guest_files != NULL) {
        for (size_t i = 0u; i < im->guest_file_count; i++) {
            if (im->guest_files[i] != NULL) {
                (void)fclose(im->guest_files[i]);
            }
        }
        free(im->guest_files);
    }
    if (!shared && im->arena.head != NULL) {
        zeus_arena_free(&im->arena);
    }
    memset(im, 0, sizeof(*im));
}

int32_t zeus_interp_find_func(const ZeusInterpModule *im, const char *name) {
    if (im == NULL || name == NULL) { return -1; }
    for (uint32_t i = 0u; i < im->func_count; i++) {
        if (im->funcs[i].name != NULL && im->funcs[i].is_defined &&
            strcmp(im->funcs[i].name, name) == 0) {
            return (int32_t)i;
        }
    }
    return -1;
}

int32_t zeus_interp_func_from_tag(const ZeusInterpModule *im, const void *ptr) {
    if (im == NULL || ptr == NULL || im->fn_tags == NULL || im->func_count == 0u) {
        return -1;
    }
    uintptr_t p = (uintptr_t)ptr;
    uintptr_t base = (uintptr_t)im->fn_tags;
    uintptr_t end = base + (uintptr_t)im->func_count;
    if (p >= base && p < end) {
        return (int32_t)(p - base);
    }
    return -1;
}

/* Guest jmp_buf stores ONLY an opaque handle cookie; real state lives in im->jmp_entries[] */
typedef struct VmJmpCookie {
    uint64_t magic;
    uint64_t handle;
} VmJmpCookie;

typedef ZeusInterpVmFrame VmFrame;

static size_t vm_align_stack_off(const uint8_t *stack_mem, size_t top, size_t al) {
    if (al <= 1u) { return top; }
    uintptr_t p = (uintptr_t)(stack_mem + top);
    uintptr_t aligned = (p + (uintptr_t)(al - 1u)) & ~(uintptr_t)(al - 1u);
    return (size_t)(aligned - (uintptr_t)stack_mem);
}

static size_t vm_scalar_size(ZeusIrType ty) {
    switch (ty) {
        case IR_VOID:  return 0u;
        case IR_I8:    return 1u;
        case IR_I16:   return 2u;
        case IR_I32:
        case IR_F32:   return 4u;
        case IR_I64:
        case IR_F64:   return 8u;
        case IR_PTR:   return sizeof(void *);
        case IR_V16I8:
        case IR_V8I16:
        case IR_V4I32:
        case IR_V2I64:
        case IR_V4F32:
        case IR_V2F64: return 16u;
        default:       return 0u;
    }
}

static int64_t vm_safe_fptosi(double dv, ZeusIrType dst_ty) {
    if (isnan(dv)) { return 0; }
    if (dst_ty == IR_I64) {
        if (dv >= 9223372036854775808.0) { return INT64_MAX; }
        if (dv < -9223372036854775808.0) { return INT64_MIN; }
        return (int64_t)dv;
    }
    if (dv >= 2147483648.0) { return (int64_t)INT32_MAX; }
    if (dv < -2147483648.0) { return (int64_t)INT32_MIN; }
    return (int64_t)(int32_t)dv;
}

static uint64_t vm_safe_fptoui(double dv, ZeusIrType dst_ty) {
    if (isnan(dv) || dv < 0.0) { return 0u; }
    if (dst_ty == IR_I64) {
        if (dv >= 18446744073709551616.0) { return UINT64_MAX; }
        return (uint64_t)dv;
    }
    if (dv >= 4294967296.0) { return (uint64_t)UINT32_MAX; }
    return (uint64_t)(uint32_t)dv;
}

static bool vm_va_span_push(ZeusInterpModule *im, const uint8_t *base, const uint8_t *end) {
    if (im == NULL) { return false; }
    if (im->va_span_count >= im->va_span_cap) {
        uint32_t nc = im->va_span_cap != 0u ? im->va_span_cap * 2u : 16u;
        ZeusInterpVaSpan *ns = (ZeusInterpVaSpan *)zeus_realloc_array(
            im->va_spans, (size_t)nc, sizeof(ZeusInterpVaSpan));
        if (ns == NULL) { return false; }
        im->va_spans = ns;
        im->va_span_cap = nc;
    }
    im->va_spans[im->va_span_count].base = base;
    im->va_spans[im->va_span_count].end = end;
    im->va_span_count++;
    return true;
}

bool zeus_interp_find_va_end(const ZeusInterpModule *im, const uint8_t *vp, const uint8_t **out_end) {
    if (out_end != NULL) { *out_end = NULL; }
    if (im == NULL || vp == NULL) { return false; }
    uintptr_t u = (uintptr_t)vp;
    for (uint32_t i = im->va_span_count; i > 0u; i--) {
        uintptr_t b = (uintptr_t)im->va_spans[i - 1u].base;
        uintptr_t e = (uintptr_t)im->va_spans[i - 1u].end;
        if (u >= b && u <= e) {
            if (out_end != NULL) { *out_end = im->va_spans[i - 1u].end; }
            return true;
        }
    }
    return false;
}

static void vm_jmp_prune_frame(ZeusInterpModule *im, const ZeusInterpCoro *coro, uint64_t frame_id) {
    if (im == NULL || im->jmp_count == 0u) { return; }
    uint32_t w = 0u;
    for (uint32_t i = 0u; i < im->jmp_count; i++) {
        if (im->jmp_entries[i].coro == coro && im->jmp_entries[i].frame_id == frame_id) {
            continue;
        }
        if (w != i) { im->jmp_entries[w] = im->jmp_entries[i]; }
        w++;
    }
    im->jmp_count = w;
}

static void vm_jmp_prune_coro(ZeusInterpModule *im, const ZeusInterpCoro *coro) {
    if (im == NULL || im->jmp_count == 0u) { return; }
    uint32_t w = 0u;
    for (uint32_t i = 0u; i < im->jmp_count; i++) {
        if (im->jmp_entries[i].coro == coro) { continue; }
        if (w != i) { im->jmp_entries[w] = im->jmp_entries[i]; }
        w++;
    }
    im->jmp_count = w;
}

static bool vm_jmp_register(ZeusInterpModule *im, const ZeusInterpJmpEntry *ent) {
    if (im == NULL || ent == NULL) { return false; }
    if (im->jmp_count >= ZEUS_INTERP_MAX_JMP_ENTRIES) { return false; }
    if (im->jmp_count >= im->jmp_cap) {
        uint32_t nc = im->jmp_cap != 0u ? im->jmp_cap * 2u : 16u;
        if (nc > ZEUS_INTERP_MAX_JMP_ENTRIES) { nc = ZEUS_INTERP_MAX_JMP_ENTRIES; }
        ZeusInterpJmpEntry *ne = (ZeusInterpJmpEntry *)zeus_realloc_array(
            im->jmp_entries, (size_t)nc, sizeof(ZeusInterpJmpEntry));
        if (ne == NULL) { return false; }
        im->jmp_entries = ne;
        im->jmp_cap = nc;
    }
    im->jmp_entries[im->jmp_count++] = *ent;
    return true;
}

bool zeus_interp_vm_jmp_register(ZeusInterpModule *im, const ZeusInterpJmpEntry *ent) {
    return vm_jmp_register(im, ent);
}

static const ZeusInterpJmpEntry *vm_jmp_lookup(const ZeusInterpModule *im, uint64_t handle) {
    if (im == NULL || handle == 0u) { return NULL; }
    for (uint32_t i = im->jmp_count; i > 0u; i--) {
        if (im->jmp_entries[i - 1u].handle == handle) {
            return &im->jmp_entries[i - 1u];
        }
    }
    return NULL;
}

static bool vm_ensure_buffers(ZeusInterpModule *im) {
    size_t want_stk = im->stack_limit > 0u ? im->stack_limit : ZEUS_INTERP_DEFAULT_STACK_CAP;
    size_t want_regs = im->reg_limit > 0u ? (size_t)im->reg_limit : ZEUS_INTERP_DEFAULT_REG_CAP;
    uint32_t want_frames = im->call_depth_limit > 0u ? im->call_depth_limit : ZEUS_INTERP_MAX_CALL_DEPTH;
    if (im->stack_mem == NULL) {
        uint64_t alloc_u64 = 0u;
        if (!zeus_add_u64((uint64_t)want_stk, 64u, &alloc_u64) || alloc_u64 > (uint64_t)SIZE_MAX) {
            return false;
        }
        im->stack_raw = (uint8_t *)malloc((size_t)alloc_u64);
        if (im->stack_raw == NULL) { return false; }
        uintptr_t p = ((uintptr_t)im->stack_raw + 63u) & ~(uintptr_t)63u;
        im->stack_mem = (uint8_t *)p;
        im->stack_cap = want_stk;
        im->stack_top = 0u;
    }
    if (im->reg_mem == NULL) {
        uint64_t rbytes = 0u;
        if (!zeus_mul_u64((uint64_t)want_regs, (uint64_t)sizeof(ZeusVmReg), &rbytes) ||
            rbytes > (uint64_t)SIZE_MAX) {
            return false;
        }
        im->reg_mem = (ZeusVmReg *)calloc(want_regs, sizeof(ZeusVmReg));
        if (im->reg_mem == NULL) { return false; }
        im->reg_cap = want_regs;
        im->reg_top = 0u;
    }
    if (im->frame_mem == NULL) {
        uint64_t fbytes = 0u;
        if (!zeus_mul_u64((uint64_t)want_frames, (uint64_t)sizeof(VmFrame), &fbytes) ||
            fbytes > (uint64_t)SIZE_MAX) {
            return false;
        }
        im->frame_mem = calloc((size_t)want_frames, sizeof(VmFrame));
        if (im->frame_mem == NULL) { return false; }
        im->frame_cap = want_frames;
        im->frame_top = 0u;
    }
    return true;
}

static inline size_t vm_eff_stack_cap(const ZeusInterpModule *im) {
    return (im->stack_limit > 0u && im->stack_limit < im->stack_cap)
               ? im->stack_limit
               : im->stack_cap;
}

static inline size_t vm_eff_reg_cap(const ZeusInterpModule *im) {
    return (im->reg_limit > 0u && (size_t)im->reg_limit < im->reg_cap)
               ? (size_t)im->reg_limit
               : im->reg_cap;
}

static bool vm_ensure_va_buf(ZeusInterpModule *im) {
    if (im->va_mem != NULL) { return true; }
    size_t want_va = ZEUS_INTERP_DEFAULT_VA_CAP;
    if (im->stack_limit > 0u && im->stack_limit < want_va) {
        want_va = im->stack_limit >= 4096u ? im->stack_limit : 4096u;
    }
    im->va_mem = (uint8_t *)malloc(want_va);
    if (im->va_mem == NULL) { return false; }
    im->va_cap = want_va;
    im->va_top = 0u;
    return true;
}

static inline uint64_t vm_umulh64(uint64_t a, uint64_t b) {
    uint64_t a0 = a & UINT64_C(0xffffffff), a1 = a >> 32;
    uint64_t b0 = b & UINT64_C(0xffffffff), b1 = b >> 32;
    uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
    uint64_t mid = (p00 >> 32) + (p01 & UINT64_C(0xffffffff)) + (p10 & UINT64_C(0xffffffff));
    return p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
}

static inline uint64_t vm_smulh64(uint64_t a, uint64_t b) {
    uint64_t hi = vm_umulh64(a, b);
    if ((a >> 63) != 0u) { hi -= b; }
    if ((b >> 63) != 0u) { hi -= a; }
    return hi;
}

static inline uint64_t ashr64_u(uint64_t u, uint32_t amt) {
    if (amt == 0u) { return u; }
    return ((int64_t)u >= 0) ? (u >> amt) : ~((~u) >> amt);
}

static inline uint32_t ashr32_u(uint32_t u, uint32_t amt) {
    if (amt == 0u) { return u; }
    return ((int32_t)u >= 0) ? (u >> amt) : ~((~u) >> amt);
}

static inline bool vm_eval_icmp64(uint8_t cmp, uint64_t a, uint64_t b) {
    switch ((ZeusIrCmp)cmp) {
        case IR_CMP_SLT: return (int64_t)a < (int64_t)b;
        case IR_CMP_SLE: return (int64_t)a <= (int64_t)b;
        case IR_CMP_SGT: return (int64_t)a > (int64_t)b;
        case IR_CMP_SGE: return (int64_t)a >= (int64_t)b;
        case IR_CMP_EQ:  return a == b;
        case IR_CMP_NE:  return a != b;
        case IR_CMP_ULT: return a < b;
        case IR_CMP_ULE: return a <= b;
        case IR_CMP_UGT: return a > b;
        case IR_CMP_UGE: return a >= b;
        default:         return false;
    }
}

static inline bool vm_eval_icmp32(uint8_t cmp, uint32_t a, uint32_t b) {
    switch ((ZeusIrCmp)cmp) {
        case IR_CMP_SLT: return (int32_t)a < (int32_t)b;
        case IR_CMP_SLE: return (int32_t)a <= (int32_t)b;
        case IR_CMP_SGT: return (int32_t)a > (int32_t)b;
        case IR_CMP_SGE: return (int32_t)a >= (int32_t)b;
        case IR_CMP_EQ:  return a == b;
        case IR_CMP_NE:  return a != b;
        case IR_CMP_ULT: return a < b;
        case IR_CMP_ULE: return a <= b;
        case IR_CMP_UGT: return a > b;
        case IR_CMP_UGE: return a >= b;
        default:         return false;
    }
}

static inline uint64_t mask_u64(ZeusIrType ty, uint64_t v) {
    switch (ty) {
        case IR_I8:  return v & 0xffu;
        case IR_I16: return v & 0xffffu;
        case IR_I32: return v & 0xffffffffu;
        default:     return v;
    }
}

static inline int64_t sext_i64(ZeusIrType ty, uint64_t v) {
    switch (ty) {
        case IR_I8:  return (int64_t)(int8_t)(uint8_t)v;
        case IR_I16: return (int64_t)(int16_t)(uint16_t)v;
        case IR_I32: return (int64_t)(int32_t)(uint32_t)v;
        default:     return (int64_t)v;
    }
}

static inline uint32_t type_bits_u(ZeusIrType ty) {
    switch (ty) {
        case IR_I8:  return 8u;
        case IR_I16: return 16u;
        case IR_I32: return 32u;
        default:     return 64u;
    }
}

static inline uint64_t ashr_u64(ZeusIrType ty, uint64_t v, uint32_t sh) {
    uint32_t bits = type_bits_u(ty);
    uint32_t amt = (bits <= 32u) ? (sh & 31u) : (sh & 63u);
    int64_t sv = sext_i64(ty, v);
    if (amt == 0u) { return mask_u64(ty, (uint64_t)sv); }
    if (sv >= 0) {
        return mask_u64(ty, ((uint64_t)sv) >> amt);
    }
    uint64_t u = (uint64_t)sv;
    uint64_t res = ~((~u) >> amt);
    return mask_u64(ty, res);
}

static uint32_t clz_u64(uint64_t v, uint32_t bits) {
    if (bits == 32u) { v &= 0xffffffffu; }
    if (v == 0u) { return bits; }
    uint32_t n = 0u;
    uint64_t bit = UINT64_C(1) << (bits - 1u);
    while ((v & bit) == 0u) {
        n++;
        bit >>= 1;
    }
    return n;
}

static uint32_t ctz_u64(uint64_t v, uint32_t bits) {
    if (bits == 32u) { v &= 0xffffffffu; }
    if (v == 0u) { return bits; }
    uint32_t n = 0u;
    while ((v & 1u) == 0u) {
        n++;
        v >>= 1;
    }
    return n;
}

static uint32_t popcnt_u64(uint64_t v, uint32_t bits) {
    if (bits == 32u) { v &= 0xffffffffu; }
    uint32_t n = 0u;
    while (v != 0u) {
        v &= (v - 1u);
        n++;
    }
    return n;
}

static uint64_t bswap_u64(uint64_t v, ZeusIrType ty) {
    if (ty == IR_I16) {
        uint16_t x = (uint16_t)v;
        return (uint64_t)((uint16_t)((x >> 8) | (uint16_t)(x << 8)));
    }
    if (ty == IR_I32) {
        uint32_t x = (uint32_t)v;
        return (uint64_t)(((x & 0x000000ffu) << 24) |
                          ((x & 0x0000ff00u) << 8) |
                          ((x & 0x00ff0000u) >> 8) |
                          ((x & 0xff000000u) >> 24));
    }
    return ((v & UINT64_C(0x00000000000000ff)) << 56) |
           ((v & UINT64_C(0x000000000000ff00)) << 40) |
           ((v & UINT64_C(0x0000000000ff0000)) << 24) |
           ((v & UINT64_C(0x00000000ff000000)) << 8) |
           ((v & UINT64_C(0x000000ff00000000)) >> 8) |
           ((v & UINT64_C(0x0000ff0000000000)) >> 24) |
           ((v & UINT64_C(0x00ff000000000000)) >> 40) |
           ((v & UINT64_C(0xff00000000000000)) >> 56);
}

static void vm_load_scalar(const void *ptr, ZeusIrType ty, ZeusVmReg *dst) {
    memset(dst, 0, sizeof(*dst));
    if (ptr == NULL) { return; }
    switch (ty) {
        case IR_I8: {
            uint8_t v = 0u;
            memcpy(&v, ptr, 1u);
            dst->u64[0] = v;
            break;
        }
        case IR_I16: {
            uint16_t v = 0u;
            memcpy(&v, ptr, 2u);
            dst->u64[0] = v;
            break;
        }
        case IR_I32: {
            uint32_t v = 0u;
            memcpy(&v, ptr, 4u);
            dst->u64[0] = v;
            break;
        }
        case IR_I64: {
            uint64_t v = 0u;
            memcpy(&v, ptr, 8u);
            dst->u64[0] = v;
            break;
        }
        case IR_F32: {
            float v = 0.0f;
            memcpy(&v, ptr, 4u);
            dst->f32[0] = v;
            break;
        }
        case IR_F64: {
            double v = 0.0;
            memcpy(&v, ptr, 8u);
            dst->f64[0] = v;
            break;
        }
        case IR_PTR: {
            void *p = NULL;
            memcpy(&p, ptr, sizeof(p));
            dst->ptr = p;
            break;
        }
        case IR_V16I8:
        case IR_V8I16:
        case IR_V4I32:
        case IR_V2I64:
        case IR_V4F32:
        case IR_V2F64: {
            memcpy(dst->u8, ptr, 16u);
            break;
        }
        case IR_VOID:
        default:
            break;
    }
}

static void vm_store_scalar(void *ptr, ZeusIrType ty, const ZeusVmReg *src) {
    if (ptr == NULL) { return; }
    switch (ty) {
        case IR_I8: {
            uint8_t v = (uint8_t)src->u64[0];
            memcpy(ptr, &v, 1u);
            break;
        }
        case IR_I16: {
            uint16_t v = (uint16_t)src->u64[0];
            memcpy(ptr, &v, 2u);
            break;
        }
        case IR_I32: {
            uint32_t v = (uint32_t)src->u64[0];
            memcpy(ptr, &v, 4u);
            break;
        }
        case IR_I64: {
            uint64_t v = src->u64[0];
            memcpy(ptr, &v, 8u);
            break;
        }
        case IR_F32: {
            float v = src->f32[0];
            memcpy(ptr, &v, 4u);
            break;
        }
        case IR_F64: {
            double v = src->f64[0];
            memcpy(ptr, &v, 8u);
            break;
        }
        case IR_PTR: {
            void *p = src->ptr;
            memcpy(ptr, &p, sizeof(p));
            break;
        }
        case IR_V16I8:
        case IR_V8I16:
        case IR_V4I32:
        case IR_V2I64:
        case IR_V4F32:
        case IR_V2F64: {
            memcpy(ptr, src->u8, 16u);
            break;
        }
        case IR_VOID:
        default:
            break;
    }
}

static bool vm_eval_icmp(ZeusIrCmp cmp, ZeusIrType ty, uint64_t a, uint64_t b) {
    uint64_t ua = mask_u64(ty, a);
    uint64_t ub = mask_u64(ty, b);
    int64_t sa = sext_i64(ty, a);
    int64_t sb = sext_i64(ty, b);
    switch (cmp) {
        case IR_CMP_EQ:  return ua == ub;
        case IR_CMP_NE:  return ua != ub;
        case IR_CMP_SLT: return sa < sb;
        case IR_CMP_SLE: return sa <= sb;
        case IR_CMP_SGT: return sa > sb;
        case IR_CMP_SGE: return sa >= sb;
        case IR_CMP_ULT: return ua < ub;
        case IR_CMP_ULE: return ua <= ub;
        case IR_CMP_UGT: return ua > ub;
        case IR_CMP_UGE: return ua >= ub;
        default:         return false;
    }
}

static bool vm_eval_fcmp(ZeusIrCmp cmp, ZeusIrType ty, const ZeusVmReg *ra, const ZeusVmReg *rb) {
    double a = (ty == IR_F32) ? (double)ra->f32[0] : ra->f64[0];
    double b = (ty == IR_F32) ? (double)rb->f32[0] : rb->f64[0];
    switch (cmp) {
        case IR_CMP_EQ:  return a == b;
        case IR_CMP_NE:  return a != b;
        case IR_CMP_SLT:
        case IR_CMP_ULT: return a < b;
        case IR_CMP_SLE:
        case IR_CMP_ULE: return a <= b;
        case IR_CMP_SGT:
        case IR_CMP_UGT: return a > b;
        case IR_CMP_SGE:
        case IR_CMP_UGE: return a >= b;
        default:         return false;
    }
}

static void vm_exec_simd(const ZeusBcInst *ins, ZeusVmReg *regs) {
    const ZeusVmReg av = regs[ins->a];
    const ZeusVmReg *a = &av;
    ZeusVmReg out;
    memset(&out, 0, sizeof(out));
    ZeusVmReg *d = &out;
    ZeusIrType ty = (ZeusIrType)ins->type;

    switch ((ZeusBcOp)ins->op) {
        case BC_VSPLAT:
            if (ty == IR_V16I8) {
                memset(d->u8, (int)(uint8_t)a->u64[0], 16u);
            } else if (ty == IR_V8I16) {
                for (int i = 0; i < 8; i++) { d->u16[i] = (uint16_t)a->u64[0]; }
            } else if (ty == IR_V4I32) {
                for (int i = 0; i < 4; i++) { d->u32[i] = (uint32_t)a->u64[0]; }
            } else if (ty == IR_V2I64) {
                d->u64[0] = a->u64[0]; d->u64[1] = a->u64[0];
            } else if (ty == IR_V4F32) {
                for (int i = 0; i < 4; i++) { d->f32[i] = a->f32[0]; }
            } else if (ty == IR_V2F64) {
                d->f64[0] = a->f64[0]; d->f64[1] = a->f64[0];
            }
            break;

        case BC_VADD: {
            const ZeusVmReg *b = &regs[ins->b];
            if (ty == IR_V16I8) { for (int i = 0; i < 16; i++) { d->u8[i] = (uint8_t)(a->u8[i] + b->u8[i]); } }
            else if (ty == IR_V8I16) { for (int i = 0; i < 8; i++) { d->u16[i] = (uint16_t)(a->u16[i] + b->u16[i]); } }
            else if (ty == IR_V4I32) { for (int i = 0; i < 4; i++) { d->u32[i] = a->u32[i] + b->u32[i]; } }
            else if (ty == IR_V2I64) { for (int i = 0; i < 2; i++) { d->u64[i] = a->u64[i] + b->u64[i]; } }
            else if (ty == IR_V4F32) { for (int i = 0; i < 4; i++) { d->f32[i] = a->f32[i] + b->f32[i]; } }
            else if (ty == IR_V2F64) { for (int i = 0; i < 2; i++) { d->f64[i] = a->f64[i] + b->f64[i]; } }
            break;
        }

        case BC_VSUB: {
            const ZeusVmReg *b = &regs[ins->b];
            if (ty == IR_V16I8) { for (int i = 0; i < 16; i++) { d->u8[i] = (uint8_t)(a->u8[i] - b->u8[i]); } }
            else if (ty == IR_V8I16) { for (int i = 0; i < 8; i++) { d->u16[i] = (uint16_t)(a->u16[i] - b->u16[i]); } }
            else if (ty == IR_V4I32) { for (int i = 0; i < 4; i++) { d->u32[i] = a->u32[i] - b->u32[i]; } }
            else if (ty == IR_V2I64) { for (int i = 0; i < 2; i++) { d->u64[i] = a->u64[i] - b->u64[i]; } }
            else if (ty == IR_V4F32) { for (int i = 0; i < 4; i++) { d->f32[i] = a->f32[i] - b->f32[i]; } }
            else if (ty == IR_V2F64) { for (int i = 0; i < 2; i++) { d->f64[i] = a->f64[i] - b->f64[i]; } }
            break;
        }

        case BC_VMUL: {
            const ZeusVmReg *b = &regs[ins->b];
            if (ty == IR_V16I8) { for (int i = 0; i < 16; i++) { d->u8[i] = (uint8_t)(a->u8[i] * b->u8[i]); } }
            else if (ty == IR_V8I16) { for (int i = 0; i < 8; i++) { d->u16[i] = (uint16_t)(a->u16[i] * b->u16[i]); } }
            else if (ty == IR_V4I32) { for (int i = 0; i < 4; i++) { d->u32[i] = a->u32[i] * b->u32[i]; } }
            else if (ty == IR_V2I64) { for (int i = 0; i < 2; i++) { d->u64[i] = a->u64[i] * b->u64[i]; } }
            else if (ty == IR_V4F32) { for (int i = 0; i < 4; i++) { d->f32[i] = a->f32[i] * b->f32[i]; } }
            else if (ty == IR_V2F64) { for (int i = 0; i < 2; i++) { d->f64[i] = a->f64[i] * b->f64[i]; } }
            break;
        }

        case BC_VFDIV: {
            const ZeusVmReg *b = &regs[ins->b];
            if (ty == IR_V4F32) { for (int i = 0; i < 4; i++) { d->f32[i] = a->f32[i] / b->f32[i]; } }
            else if (ty == IR_V2F64) { for (int i = 0; i < 2; i++) { d->f64[i] = a->f64[i] / b->f64[i]; } }
            break;
        }

        case BC_VAND: {
            const ZeusVmReg *b = &regs[ins->b];
            d->u64[0] = a->u64[0] & b->u64[0]; d->u64[1] = a->u64[1] & b->u64[1];
            break;
        }
        case BC_VOR: {
            const ZeusVmReg *b = &regs[ins->b];
            d->u64[0] = a->u64[0] | b->u64[0]; d->u64[1] = a->u64[1] | b->u64[1];
            break;
        }
        case BC_VXOR: {
            const ZeusVmReg *b = &regs[ins->b];
            d->u64[0] = a->u64[0] ^ b->u64[0]; d->u64[1] = a->u64[1] ^ b->u64[1];
            break;
        }

        case BC_VSMIN: {
            const ZeusVmReg *b = &regs[ins->b];
            if (ty == IR_V16I8) { for (int i = 0; i < 16; i++) { int8_t x = (int8_t)a->u8[i], y = (int8_t)b->u8[i]; d->u8[i] = (uint8_t)(x < y ? x : y); } }
            else if (ty == IR_V8I16) { for (int i = 0; i < 8; i++) { int16_t x = (int16_t)a->u16[i], y = (int16_t)b->u16[i]; d->u16[i] = (uint16_t)(x < y ? x : y); } }
            else if (ty == IR_V2I64) { for (int i = 0; i < 2; i++) { d->i64[i] = a->i64[i] < b->i64[i] ? a->i64[i] : b->i64[i]; } }
            else if (ty == IR_V4F32) { for (int i = 0; i < 4; i++) { d->f32[i] = a->f32[i] < b->f32[i] ? a->f32[i] : b->f32[i]; } }
            else if (ty == IR_V2F64) { for (int i = 0; i < 2; i++) { d->f64[i] = a->f64[i] < b->f64[i] ? a->f64[i] : b->f64[i]; } }
            else { for (int i = 0; i < 4; i++) { d->i32[i] = a->i32[i] < b->i32[i] ? a->i32[i] : b->i32[i]; } }
            break;
        }
        case BC_VSMAX: {
            const ZeusVmReg *b = &regs[ins->b];
            if (ty == IR_V16I8) { for (int i = 0; i < 16; i++) { int8_t x = (int8_t)a->u8[i], y = (int8_t)b->u8[i]; d->u8[i] = (uint8_t)(x > y ? x : y); } }
            else if (ty == IR_V8I16) { for (int i = 0; i < 8; i++) { int16_t x = (int16_t)a->u16[i], y = (int16_t)b->u16[i]; d->u16[i] = (uint16_t)(x > y ? x : y); } }
            else if (ty == IR_V2I64) { for (int i = 0; i < 2; i++) { d->i64[i] = a->i64[i] > b->i64[i] ? a->i64[i] : b->i64[i]; } }
            else if (ty == IR_V4F32) { for (int i = 0; i < 4; i++) { d->f32[i] = a->f32[i] > b->f32[i] ? a->f32[i] : b->f32[i]; } }
            else if (ty == IR_V2F64) { for (int i = 0; i < 2; i++) { d->f64[i] = a->f64[i] > b->f64[i] ? a->f64[i] : b->f64[i]; } }
            else { for (int i = 0; i < 4; i++) { d->i32[i] = a->i32[i] > b->i32[i] ? a->i32[i] : b->i32[i]; } }
            break;
        }
        case BC_VUMIN: {
            const ZeusVmReg *b = &regs[ins->b];
            if (ty == IR_V16I8) { for (int i = 0; i < 16; i++) { d->u8[i] = a->u8[i] < b->u8[i] ? a->u8[i] : b->u8[i]; } }
            else if (ty == IR_V8I16) { for (int i = 0; i < 8; i++) { d->u16[i] = a->u16[i] < b->u16[i] ? a->u16[i] : b->u16[i]; } }
            else if (ty == IR_V2I64) { for (int i = 0; i < 2; i++) { d->u64[i] = a->u64[i] < b->u64[i] ? a->u64[i] : b->u64[i]; } }
            else if (ty == IR_V4F32) { for (int i = 0; i < 4; i++) { d->f32[i] = a->f32[i] < b->f32[i] ? a->f32[i] : b->f32[i]; } }
            else if (ty == IR_V2F64) { for (int i = 0; i < 2; i++) { d->f64[i] = a->f64[i] < b->f64[i] ? a->f64[i] : b->f64[i]; } }
            else { for (int i = 0; i < 4; i++) { d->u32[i] = a->u32[i] < b->u32[i] ? a->u32[i] : b->u32[i]; } }
            break;
        }
        case BC_VUMAX: {
            const ZeusVmReg *b = &regs[ins->b];
            if (ty == IR_V16I8) { for (int i = 0; i < 16; i++) { d->u8[i] = a->u8[i] > b->u8[i] ? a->u8[i] : b->u8[i]; } }
            else if (ty == IR_V8I16) { for (int i = 0; i < 8; i++) { d->u16[i] = a->u16[i] > b->u16[i] ? a->u16[i] : b->u16[i]; } }
            else if (ty == IR_V2I64) { for (int i = 0; i < 2; i++) { d->u64[i] = a->u64[i] > b->u64[i] ? a->u64[i] : b->u64[i]; } }
            else if (ty == IR_V4F32) { for (int i = 0; i < 4; i++) { d->f32[i] = a->f32[i] > b->f32[i] ? a->f32[i] : b->f32[i]; } }
            else if (ty == IR_V2F64) { for (int i = 0; i < 2; i++) { d->f64[i] = a->f64[i] > b->f64[i] ? a->f64[i] : b->f64[i]; } }
            else { for (int i = 0; i < 4; i++) { d->u32[i] = a->u32[i] > b->u32[i] ? a->u32[i] : b->u32[i]; } }
            break;
        }

        case BC_VCMP: {
            const ZeusVmReg *b = &regs[ins->b];
            ZeusIrType vty = (ZeusIrType)ins->flags;
            ZeusIrCmp cmp = (ZeusIrCmp)ins->cmp;
            if (vty == IR_V16I8) {
                for (int i = 0; i < 16; i++) {
                    int8_t sa = (int8_t)a->u8[i], sb = (int8_t)b->u8[i];
                    uint8_t ua = a->u8[i], ub = b->u8[i];
                    bool r = false;
                    switch (cmp) {
                        case IR_CMP_EQ:  r = (ua == ub); break;
                        case IR_CMP_NE:  r = (ua != ub); break;
                        case IR_CMP_SLT: r = (sa <  sb); break;
                        case IR_CMP_SLE: r = (sa <= sb); break;
                        case IR_CMP_SGT: r = (sa >  sb); break;
                        case IR_CMP_SGE: r = (sa >= sb); break;
                        case IR_CMP_ULT: r = (ua <  ub); break;
                        case IR_CMP_ULE: r = (ua <= ub); break;
                        case IR_CMP_UGT: r = (ua >  ub); break;
                        case IR_CMP_UGE: r = (ua >= ub); break;
                    }
                    d->u8[i] = r ? 0xffu : 0u;
                }
            } else if (vty == IR_V8I16) {
                for (int i = 0; i < 8; i++) {
                    int16_t sa = (int16_t)a->u16[i], sb = (int16_t)b->u16[i];
                    uint16_t ua = a->u16[i], ub = b->u16[i];
                    bool r = false;
                    switch (cmp) {
                        case IR_CMP_EQ:  r = (ua == ub); break;
                        case IR_CMP_NE:  r = (ua != ub); break;
                        case IR_CMP_SLT: r = (sa <  sb); break;
                        case IR_CMP_SLE: r = (sa <= sb); break;
                        case IR_CMP_SGT: r = (sa >  sb); break;
                        case IR_CMP_SGE: r = (sa >= sb); break;
                        case IR_CMP_ULT: r = (ua <  ub); break;
                        case IR_CMP_ULE: r = (ua <= ub); break;
                        case IR_CMP_UGT: r = (ua >  ub); break;
                        case IR_CMP_UGE: r = (ua >= ub); break;
                    }
                    d->u16[i] = r ? 0xffffu : 0u;
                }
            } else if (vty == IR_V4I32) {
                for (int i = 0; i < 4; i++) {
                    bool r = false;
                    switch (cmp) {
                        case IR_CMP_EQ:  r = (a->i32[i] == b->i32[i]); break;
                        case IR_CMP_NE:  r = (a->i32[i] != b->i32[i]); break;
                        case IR_CMP_SLT: r = (a->i32[i] <  b->i32[i]); break;
                        case IR_CMP_SLE: r = (a->i32[i] <= b->i32[i]); break;
                        case IR_CMP_SGT: r = (a->i32[i] >  b->i32[i]); break;
                        case IR_CMP_SGE: r = (a->i32[i] >= b->i32[i]); break;
                        case IR_CMP_ULT: r = (a->u32[i] <  b->u32[i]); break;
                        case IR_CMP_ULE: r = (a->u32[i] <= b->u32[i]); break;
                        case IR_CMP_UGT: r = (a->u32[i] >  b->u32[i]); break;
                        case IR_CMP_UGE: r = (a->u32[i] >= b->u32[i]); break;
                    }
                    d->u32[i] = r ? UINT32_MAX : 0u;
                }
            } else if (vty == IR_V2I64) {
                for (int i = 0; i < 2; i++) {
                    bool r = false;
                    switch (cmp) {
                        case IR_CMP_EQ:  r = (a->i64[i] == b->i64[i]); break;
                        case IR_CMP_NE:  r = (a->i64[i] != b->i64[i]); break;
                        case IR_CMP_SLT: r = (a->i64[i] <  b->i64[i]); break;
                        case IR_CMP_SLE: r = (a->i64[i] <= b->i64[i]); break;
                        case IR_CMP_SGT: r = (a->i64[i] >  b->i64[i]); break;
                        case IR_CMP_SGE: r = (a->i64[i] >= b->i64[i]); break;
                        case IR_CMP_ULT: r = (a->u64[i] <  b->u64[i]); break;
                        case IR_CMP_ULE: r = (a->u64[i] <= b->u64[i]); break;
                        case IR_CMP_UGT: r = (a->u64[i] >  b->u64[i]); break;
                        case IR_CMP_UGE: r = (a->u64[i] >= b->u64[i]); break;
                    }
                    d->u64[i] = r ? UINT64_MAX : 0u;
                }
            } else if (vty == IR_V4F32) {
                for (int i = 0; i < 4; i++) {
                    bool r = false;
                    switch (cmp) {
                        case IR_CMP_EQ:  r = (a->f32[i] == b->f32[i]); break;
                        case IR_CMP_NE:  r = (a->f32[i] != b->f32[i]); break;
                        case IR_CMP_SLT: case IR_CMP_ULT: r = (a->f32[i] <  b->f32[i]); break;
                        case IR_CMP_SLE: case IR_CMP_ULE: r = (a->f32[i] <= b->f32[i]); break;
                        case IR_CMP_SGT: case IR_CMP_UGT: r = (a->f32[i] >  b->f32[i]); break;
                        case IR_CMP_SGE: case IR_CMP_UGE: r = (a->f32[i] >= b->f32[i]); break;
                    }
                    d->u32[i] = r ? UINT32_MAX : 0u;
                }
            } else { /* IR_V2F64 */
                for (int i = 0; i < 2; i++) {
                    bool r = false;
                    switch (cmp) {
                        case IR_CMP_EQ:  r = (a->f64[i] == b->f64[i]); break;
                        case IR_CMP_NE:  r = (a->f64[i] != b->f64[i]); break;
                        case IR_CMP_SLT: case IR_CMP_ULT: r = (a->f64[i] <  b->f64[i]); break;
                        case IR_CMP_SLE: case IR_CMP_ULE: r = (a->f64[i] <= b->f64[i]); break;
                        case IR_CMP_SGT: case IR_CMP_UGT: r = (a->f64[i] >  b->f64[i]); break;
                        case IR_CMP_SGE: case IR_CMP_UGE: r = (a->f64[i] >= b->f64[i]); break;
                    }
                    d->u64[i] = r ? UINT64_MAX : 0u;
                }
            }
            break;
        }

        case BC_VMOVMASK: {
            ZeusIrType vty = (ZeusIrType)ins->flags;
            uint32_t m = 0u;
            if (vty == IR_V16I8) {
                for (int i = 0; i < 16; i++) {
                    if ((a->u8[i] & 0x80u) != 0u) { m |= (1u << (uint32_t)i); }
                }
            } else if (vty == IR_V8I16) {
                for (int i = 0; i < 8; i++) {
                    if ((a->u16[i] & 0x8000u) != 0u) { m |= (1u << (uint32_t)i); }
                }
            } else if (vty == IR_V2I64 || vty == IR_V2F64) {
                if ((a->u64[0] >> 63) != 0u) { m |= 1u; }
                if ((a->u64[1] >> 63) != 0u) { m |= 2u; }
            } else {
                for (int i = 0; i < 4; i++) {
                    if ((a->u32[i] >> 31) != 0u) { m |= (1u << (uint32_t)i); }
                }
            }
            d->u64[0] = m;
            break;
        }

        case BC_VPACK: {
            const ZeusVmReg *b = &regs[ins->b];
            d->f64[0] = a->f64[0];
            d->f64[1] = b->f64[0];
            break;
        }

        case BC_VSADDLP:
            d->i64[0] = (int64_t)a->i32[0] + (int64_t)a->i32[1];
            d->i64[1] = (int64_t)a->i32[2] + (int64_t)a->i32[3];
            break;

        case BC_VSMUL_SUM: {
            const ZeusVmReg *b = &regs[ins->b];
            d->u64[0] = (uint64_t)((int64_t)a->i32[0] * (int64_t)b->i32[0]) +
                        (uint64_t)((int64_t)a->i32[2] * (int64_t)b->i32[2]);
            d->u64[1] = (uint64_t)((int64_t)a->i32[1] * (int64_t)b->i32[1]) +
                        (uint64_t)((int64_t)a->i32[3] * (int64_t)b->i32[3]);
            break;
        }

        case BC_VREDUCE_ADD: {
            ZeusIrType vty = (ZeusIrType)ins->flags;
            if (vty == IR_V16I8) {
                uint8_t acc = 0u;
                for (int i = 0; i < 16; i++) { acc = (uint8_t)(acc + a->u8[i]); }
                d->u64[0] = acc;
            } else if (vty == IR_V8I16) {
                uint16_t acc = 0u;
                for (int i = 0; i < 8; i++) { acc = (uint16_t)(acc + a->u16[i]); }
                d->u64[0] = acc;
            } else if (vty == IR_V2I64) { d->u64[0] = a->u64[0] + a->u64[1]; }
            else if (vty == IR_V4I32) { d->u64[0] = (uint32_t)(a->u32[0] + a->u32[1] + a->u32[2] + a->u32[3]); }
            else if (vty == IR_V4F32) { d->f32[0] = (a->f32[0] + a->f32[1]) + (a->f32[2] + a->f32[3]); }
            else if (vty == IR_V2F64) { d->f64[0] = a->f64[0] + a->f64[1]; }
            break;
        }
        case BC_VREDUCE_AND: {
            ZeusIrType vty = (ZeusIrType)ins->flags;
            if (vty == IR_V16I8) { uint8_t acc = a->u8[0]; for (int i = 1; i < 16; i++) { acc &= a->u8[i]; } d->u64[0] = acc; }
            else if (vty == IR_V8I16) { uint16_t acc = a->u16[0]; for (int i = 1; i < 8; i++) { acc &= a->u16[i]; } d->u64[0] = acc; }
            else if (vty == IR_V2I64) { d->u64[0] = a->u64[0] & a->u64[1]; }
            else { d->u64[0] = (uint32_t)(a->u32[0] & a->u32[1] & a->u32[2] & a->u32[3]); }
            break;
        }
        case BC_VREDUCE_OR: {
            ZeusIrType vty = (ZeusIrType)ins->flags;
            if (vty == IR_V16I8) { uint8_t acc = a->u8[0]; for (int i = 1; i < 16; i++) { acc |= a->u8[i]; } d->u64[0] = acc; }
            else if (vty == IR_V8I16) { uint16_t acc = a->u16[0]; for (int i = 1; i < 8; i++) { acc |= a->u16[i]; } d->u64[0] = acc; }
            else if (vty == IR_V2I64) { d->u64[0] = a->u64[0] | a->u64[1]; }
            else { d->u64[0] = (uint32_t)(a->u32[0] | a->u32[1] | a->u32[2] | a->u32[3]); }
            break;
        }
        case BC_VREDUCE_XOR: {
            ZeusIrType vty = (ZeusIrType)ins->flags;
            if (vty == IR_V16I8) { uint8_t acc = a->u8[0]; for (int i = 1; i < 16; i++) { acc ^= a->u8[i]; } d->u64[0] = acc; }
            else if (vty == IR_V8I16) { uint16_t acc = a->u16[0]; for (int i = 1; i < 8; i++) { acc ^= a->u16[i]; } d->u64[0] = acc; }
            else if (vty == IR_V2I64) { d->u64[0] = a->u64[0] ^ a->u64[1]; }
            else { d->u64[0] = (uint32_t)(a->u32[0] ^ a->u32[1] ^ a->u32[2] ^ a->u32[3]); }
            break;
        }
        case BC_VREDUCE_SMIN: {
            ZeusIrType vty = (ZeusIrType)ins->flags;
            if (vty == IR_V16I8) { int8_t m = (int8_t)a->u8[0]; for (int i = 1; i < 16; i++) { if ((int8_t)a->u8[i] < m) { m = (int8_t)a->u8[i]; } } d->u64[0] = (uint8_t)m; }
            else if (vty == IR_V8I16) { int16_t m = (int16_t)a->u16[0]; for (int i = 1; i < 8; i++) { if ((int16_t)a->u16[i] < m) { m = (int16_t)a->u16[i]; } } d->u64[0] = (uint16_t)m; }
            else if (vty == IR_V2I64) { d->i64[0] = a->i64[0] < a->i64[1] ? a->i64[0] : a->i64[1]; }
            else if (vty == IR_V4F32) { float m = a->f32[0]; for (int i = 1; i < 4; i++) { if (a->f32[i] < m) { m = a->f32[i]; } } d->f32[0] = m; }
            else if (vty == IR_V2F64) { d->f64[0] = a->f64[0] < a->f64[1] ? a->f64[0] : a->f64[1]; }
            else { int32_t m = a->i32[0]; for (int i = 1; i < 4; i++) { if (a->i32[i] < m) { m = a->i32[i]; } } d->u64[0] = (uint32_t)m; }
            break;
        }
        case BC_VREDUCE_SMAX: {
            ZeusIrType vty = (ZeusIrType)ins->flags;
            if (vty == IR_V16I8) { int8_t m = (int8_t)a->u8[0]; for (int i = 1; i < 16; i++) { if ((int8_t)a->u8[i] > m) { m = (int8_t)a->u8[i]; } } d->u64[0] = (uint8_t)m; }
            else if (vty == IR_V8I16) { int16_t m = (int16_t)a->u16[0]; for (int i = 1; i < 8; i++) { if ((int16_t)a->u16[i] > m) { m = (int16_t)a->u16[i]; } } d->u64[0] = (uint16_t)m; }
            else if (vty == IR_V2I64) { d->i64[0] = a->i64[0] > a->i64[1] ? a->i64[0] : a->i64[1]; }
            else if (vty == IR_V4F32) { float m = a->f32[0]; for (int i = 1; i < 4; i++) { if (a->f32[i] > m) { m = a->f32[i]; } } d->f32[0] = m; }
            else if (vty == IR_V2F64) { d->f64[0] = a->f64[0] > a->f64[1] ? a->f64[0] : a->f64[1]; }
            else { int32_t m = a->i32[0]; for (int i = 1; i < 4; i++) { if (a->i32[i] > m) { m = a->i32[i]; } } d->u64[0] = (uint32_t)m; }
            break;
        }
        case BC_VREDUCE_UMIN: {
            ZeusIrType vty = (ZeusIrType)ins->flags;
            if (vty == IR_V16I8) { uint8_t m = a->u8[0]; for (int i = 1; i < 16; i++) { if (a->u8[i] < m) { m = a->u8[i]; } } d->u64[0] = m; }
            else if (vty == IR_V8I16) { uint16_t m = a->u16[0]; for (int i = 1; i < 8; i++) { if (a->u16[i] < m) { m = a->u16[i]; } } d->u64[0] = m; }
            else if (vty == IR_V2I64) { d->u64[0] = a->u64[0] < a->u64[1] ? a->u64[0] : a->u64[1]; }
            else if (vty == IR_V4F32) { float m = a->f32[0]; for (int i = 1; i < 4; i++) { if (a->f32[i] < m) { m = a->f32[i]; } } d->f32[0] = m; }
            else if (vty == IR_V2F64) { d->f64[0] = a->f64[0] < a->f64[1] ? a->f64[0] : a->f64[1]; }
            else { uint32_t m = a->u32[0]; for (int i = 1; i < 4; i++) { if (a->u32[i] < m) { m = a->u32[i]; } } d->u64[0] = m; }
            break;
        }
        case BC_VREDUCE_UMAX: {
            ZeusIrType vty = (ZeusIrType)ins->flags;
            if (vty == IR_V16I8) { uint8_t m = a->u8[0]; for (int i = 1; i < 16; i++) { if (a->u8[i] > m) { m = a->u8[i]; } } d->u64[0] = m; }
            else if (vty == IR_V8I16) { uint16_t m = a->u16[0]; for (int i = 1; i < 8; i++) { if (a->u16[i] > m) { m = a->u16[i]; } } d->u64[0] = m; }
            else if (vty == IR_V2I64) { d->u64[0] = a->u64[0] > a->u64[1] ? a->u64[0] : a->u64[1]; }
            else if (vty == IR_V4F32) { float m = a->f32[0]; for (int i = 1; i < 4; i++) { if (a->f32[i] > m) { m = a->f32[i]; } } d->f32[0] = m; }
            else if (vty == IR_V2F64) { d->f64[0] = a->f64[0] > a->f64[1] ? a->f64[0] : a->f64[1]; }
            else { uint32_t m = a->u32[0]; for (int i = 1; i < 4; i++) { if (a->u32[i] > m) { m = a->u32[i]; } } d->u64[0] = m; }
            break;
        }
        case BC_VBITCAST:
            *d = *a;
            break;
        case BC_VSHUFFLE: {
            const ZeusVmReg *b = &regs[ins->b];
            for (int i = 0; i < 16; i++) {
                uint8_t idx = b->u8[i];
                if (ins->cmp == 1u) {
                    d->u8[i] = (idx & 0x80u) != 0u ? 0u : a->u8[idx & 15u];
                } else {
                    d->u8[i] = idx < 16u ? a->u8[idx] : 0u;
                }
            }
            break;
        }
        case BC_VEXT: {
            const ZeusVmReg *b = &regs[ins->b];
            uint32_t sh = (uint32_t)ins->flags & 15u;
            for (uint32_t i = 0u; i < 16u; i++) {
                uint32_t idx = i + sh;
                d->u8[i] = idx < 16u ? a->u8[idx] : b->u8[idx - 16u];
            }
            break;
        }
        case BC_VSHIFT: {
            uint32_t sh = (uint32_t)ins->flags;
            uint8_t k = ins->cmp;
            if (ty == IR_V16I8) {
                for (int i = 0; i < 16; i++) {
                    if (sh >= 8u) { d->u8[i] = (k == 2u && (a->u8[i] & 0x80u) != 0u) ? 0xffu : 0u; }
                    else if (k == 0u) { d->u8[i] = (uint8_t)(a->u8[i] << sh); }
                    else if (k == 1u) { d->u8[i] = (uint8_t)(a->u8[i] >> sh); }
                    else { d->u8[i] = (uint8_t)((int8_t)a->u8[i] >> sh); }
                }
            } else if (ty == IR_V8I16) {
                for (int i = 0; i < 8; i++) {
                    if (sh >= 16u) { d->u16[i] = (k == 2u && (a->u16[i] & 0x8000u) != 0u) ? 0xffffu : 0u; }
                    else if (k == 0u) { d->u16[i] = (uint16_t)(a->u16[i] << sh); }
                    else if (k == 1u) { d->u16[i] = (uint16_t)(a->u16[i] >> sh); }
                    else { d->u16[i] = (uint16_t)((int16_t)a->u16[i] >> sh); }
                }
            } else if (ty == IR_V4I32) {
                for (int i = 0; i < 4; i++) {
                    if (sh >= 32u) { d->u32[i] = (k == 2u && (a->u32[i] >> 31) != 0u) ? UINT32_MAX : 0u; }
                    else if (k == 0u) { d->u32[i] = a->u32[i] << sh; }
                    else if (k == 1u) { d->u32[i] = a->u32[i] >> sh; }
                    else { d->u32[i] = (uint32_t)(a->i32[i] >> sh); }
                }
            } else {
                for (int i = 0; i < 2; i++) {
                    if (sh >= 64u) { d->u64[i] = (k == 2u && (a->u64[i] >> 63) != 0u) ? UINT64_MAX : 0u; }
                    else if (k == 0u) { d->u64[i] = a->u64[i] << sh; }
                    else if (k == 1u) { d->u64[i] = a->u64[i] >> sh; }
                    else { d->u64[i] = (uint64_t)(a->i64[i] >> sh); }
                }
            }
            break;
        }
        case BC_CRC32: {
            const ZeusVmReg *b = &regs[ins->b];
            uint32_t crc = (uint32_t)a->u64[0];
            uint64_t val = b->u64[0];
            uint32_t sub = ins->cmp;
            uint32_t poly = ((sub & 4u) != 0u) ? 0x82f63b78u : 0xedb88320u;
            uint32_t nbits = 8u << (sub & 3u);
            for (uint32_t bi = 0u; bi < nbits; bi++) {
                uint32_t bit = (crc ^ (uint32_t)(val >> bi)) & 1u;
                crc = (crc >> 1) ^ (bit ? poly : 0u);
            }
            d->u64[0] = (uint64_t)crc;
            d->u64[1] = 0u;
            break;
        }
        default: break;
    }
    regs[ins->dst] = out;
}

static ZeusInterpDebugAction vm_fire_debug_hook(ZeusInterpModule *im, ZeusInterpDebugEvent ev,
                                               const char *trap_msg, const VmFrame *frames,
                                               uint32_t depth) {
    if (im == NULL || !im->debug_active || im->debug_hook == NULL || depth == 0u) {
        return ZEUS_DBG_ACT_CONTINUE;
    }
    ZeusInterpDebugFrame stack_buf[64];
    ZeusInterpDebugFrame *df = (depth <= 64u)
                                  ? stack_buf
                                  : (ZeusInterpDebugFrame *)calloc(depth, sizeof(ZeusInterpDebugFrame));
    if (df == NULL) { return ZEUS_DBG_ACT_CONTINUE; }
    for (uint32_t i = 0u; i < depth; i++) {
        const VmFrame *f = &frames[i];
        const ZeusInterpFunc *fn = &im->funcs[f->func_idx];
        uint32_t ln = fn->src_line;
        if (fn->code_lines != NULL && fn->code_count > 0u) {
            uint32_t pc_i = f->pc;
            if (i + 1u < depth && pc_i > 0u) { pc_i--; }
            if (pc_i >= fn->code_count) { pc_i = fn->code_count - 1u; }
            if (fn->code_lines[pc_i] != 0u) {
                ln = fn->code_lines[pc_i];
            } else {
                for (uint32_t back = pc_i; back > 0u; back--) {
                    if (fn->code_lines[back - 1u] != 0u) {
                        ln = fn->code_lines[back - 1u];
                        break;
                    }
                }
            }
        }
        df[i].func_idx = f->func_idx;
        df[i].func_name = fn->name;
        df[i].src_file = fn->src_file;
        df[i].line = ln;
        df[i].pc = f->pc;
        df[i].frame_sp = im->stack_mem + f->stack_base;
        df[i].regs = im->reg_mem + f->reg_base;
    }
    ZeusInterpDebugAction act = im->debug_hook(im, ev, trap_msg, df, depth, im->debug_ud);
    if (df != stack_buf) { free(df); }
    return act;
}

static ZeusStatus vm_exec_frames(ZeusInterpModule *im, uint32_t entry_frame_top,
                                uint32_t initial_depth, uint32_t max_depth, uint32_t lim_depth,
                                size_t entry_stack_top, size_t entry_reg_top, size_t entry_va_top,
                                ZeusInterpCoro *coro, ZeusVmReg *out_ret) {
    VmFrame *frames = (VmFrame *)im->frame_mem + entry_frame_top;
    uint32_t depth = initial_depth;

    ZeusStatus status = ZEUS_OK;
    ZeusVmReg final_ret;
    memset(&final_ret, 0, sizeof(final_ret));

    uint64_t step_limit = im->step_limit;
    uint64_t steps = im->steps_executed;
    bool check_mem = (im->sandbox_flags != ZEUS_SANDBOX_NONE) ||
                     (coro != NULL && coro->restored_from_snapshot);
    bool trap_null = check_mem || im->safec_enabled;
    const volatile int *intr_flag = im->interrupt_flag;
    const bool dbg_on = (im->debug_active && im->debug_hook != NULL);
    const bool trace_on = (im->trace_cb != NULL);
    uint32_t dbg_last_line = 0u;
    uint32_t dbg_last_depth = 0u;
    uint32_t entry_va_span_count = im->va_span_count;
    size_t eff_stack_cap = vm_eff_stack_cap(im);
    size_t eff_reg_cap = vm_eff_reg_cap(im);
    const char *trap_reason = NULL;

#define VM_CHECK_MEM(p_, len_, wr_)                                                      \
    do {                                                                                 \
        if (check_mem && !zeus_interp_module_ptr_valid(im, (p_), (len_), (wr_))) {        \
            goto mem_trap;                                                               \
        }                                                                                \
    } while (0)

#if defined(ZEUS_INTERP_THREADED) && (defined(__GNUC__) || defined(__clang__))
#define VM_USE_THREADED 1
typedef struct ZeusThreadedInst {
    const void *handler;
    uint32_t dst;
    uint32_t a;
    uint32_t b;
    uint8_t type;
    uint8_t cmp;
    uint8_t flags;
    uint8_t op;
    const struct ZeusThreadedInst *target;
} ZeusThreadedInst;
_Static_assert(sizeof(ZeusThreadedInst) == 32u, "ZeusThreadedInst must be 32 bytes");
#else
#define VM_USE_THREADED 0
#endif

#if VM_USE_THREADED
#define VM_STEPS_DELTA() ((uint64_t)(ins - blk_start) + 1u)
#define VM_RESET_BLK()   (blk_start = ins + 1)
#else
#define VM_STEPS_DELTA() ((uint64_t)(ip - blk_start))
#define VM_RESET_BLK()   (blk_start = ip)
#endif

#define VM_CHARGE_STEPS()                                                                \
    do {                                                                                 \
        uint64_t vm_delta_ = VM_STEPS_DELTA();                                           \
        steps = (steps <= UINT64_MAX - vm_delta_) ? (steps + vm_delta_) : UINT64_MAX;    \
        VM_RESET_BLK();                                                                  \
        if (intr_flag != NULL && *intr_flag != 0) {                                      \
            im->steps_executed = steps;                                                  \
            if (coro != NULL) {                                                          \
                fr->pc = VM_CUR_PC() - 1u;                                               \
                coro->frame_top = depth;                                                 \
                coro->step_paused = true;                                                \
                status = ZEUS_ERR_LIMIT;                                                  \
                goto done_suspend;                                                       \
            }                                                                            \
            if (im->diags != NULL) {                                                     \
                ZeusSourceLoc loc = {fn->name, 0u, 0u, 0u, 0u};                           \
                zeus_diag_emit(im->diags, ZEUS_DIAG_ERROR, loc,                            \
                              "interpreter interrupted");                                \
            }                                                                            \
            status = ZEUS_ERR_LIMIT;                                                      \
            goto done;                                                                   \
        }                                                                                \
        if (step_limit != 0u && steps > step_limit) {                                    \
            im->steps_executed = steps;                                                  \
            if (coro != NULL) {                                                          \
                fr->pc = VM_CUR_PC() - 1u;                                               \
                coro->frame_top = depth;                                                 \
                coro->step_paused = true;                                                \
                status = ZEUS_ERR_LIMIT;                                                  \
                goto done_suspend;                                                       \
            }                                                                            \
            if (im->diags != NULL) {                                                     \
                ZeusSourceLoc loc = {fn->name, 0u, 0u, 0u, 0u};                           \
                zeus_diag_emitf(im->diags, ZEUS_DIAG_ERROR, loc,                           \
                               "interpreter step limit (%llu) exceeded",                 \
                               (unsigned long long)step_limit);                          \
            }                                                                            \
            if (dbg_on) {                                                                \
                fr->pc = VM_CUR_PC() - 1u;                                               \
                (void)vm_fire_debug_hook(im, ZEUS_DBG_EV_LIMIT,                           \
                                         "interpreter step limit exceeded", frames, depth); \
            }                                                                            \
            status = ZEUS_ERR_LIMIT;                                                      \
            goto done;                                                                   \
        }                                                                                \
    } while (0)

    if (entry_frame_top != UINT32_MAX && trace_on && depth > 0u &&
        frames[depth - 1u].pc == 0u) {
        uint32_t fidx = frames[depth - 1u].func_idx;
        im->trace_cb(im->owner_vm_inst, ZEUS_VM_TRACE_ENTER, fidx,
                     im->funcs[fidx].name, entry_frame_top + depth, steps, im->trace_ud);
    }

    while (depth > 0u) {
        VmFrame *fr = &frames[depth - 1u];
        ZeusInterpFunc *fn = &im->funcs[fr->func_idx];
        const ZeusBcInst *code = fn->code;
        void *const *ptr_pool = (im->inst_ptr_pools != NULL)
                                    ? im->inst_ptr_pools[fr->func_idx]
                                    : fn->ptr_pool;
        ZeusVmReg *regs = im->reg_mem + fr->reg_base;
        uint8_t *frame_sp = im->stack_mem + fr->stack_base;

#if VM_USE_THREADED
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wgnu-label-as-value"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wpedantic"
#endif
        static const void *const k_vm_disp[BC_OP_COUNT] = {
            [BC_NOP] = __extension__ &&L_BC_NOP,
            [BC_MOV] = __extension__ &&L_BC_MOV,
            [BC_CONST_U64] = __extension__ &&L_BC_CONST_U64,
            [BC_CONST_F64] = __extension__ &&L_BC_CONST_F64,
            [BC_ADDR_PTR] = __extension__ &&L_BC_ADDR_PTR,
            [BC_ALLOCA] = __extension__ &&L_BC_ALLOCA,
            [BC_DYN_ALLOCA] = __extension__ &&L_BC_DYN_ALLOCA,
            [BC_ARG_SCALAR] = __extension__ &&L_BC_ARG_SCALAR,
            [BC_ARG_AGG] = __extension__ &&L_BC_ARG_AGG,
            [BC_FRAME_ADDR] = __extension__ &&L_BC_FRAME_ADDR,
            [BC_LOAD] = __extension__ &&L_BC_LOAD,
            [BC_STORE] = __extension__ &&L_BC_STORE,
            [BC_ADD] = __extension__ &&L_BC_ADD,
            [BC_SUB] = __extension__ &&L_BC_SUB,
            [BC_MUL] = __extension__ &&L_BC_MUL,
            [BC_SDIV] = __extension__ &&L_BC_SDIV,
            [BC_UDIV] = __extension__ &&L_BC_UDIV,
            [BC_SREM] = __extension__ &&L_BC_SREM,
            [BC_UREM] = __extension__ &&L_BC_UREM,
            [BC_AND] = __extension__ &&L_BC_AND,
            [BC_OR] = __extension__ &&L_BC_OR,
            [BC_XOR] = __extension__ &&L_BC_XOR,
            [BC_SHL] = __extension__ &&L_BC_SHL,
            [BC_LSHR] = __extension__ &&L_BC_LSHR,
            [BC_ASHR] = __extension__ &&L_BC_ASHR,
            [BC_ROTR] = __extension__ &&L_BC_ROTR,
            [BC_NEG] = __extension__ &&L_BC_NEG,
            [BC_NOT] = __extension__ &&L_BC_NOT,
            [BC_CLZ] = __extension__ &&L_BC_CLZ,
            [BC_CTZ] = __extension__ &&L_BC_CTZ,
            [BC_BSWAP] = __extension__ &&L_BC_BSWAP,
            [BC_POPCNT] = __extension__ &&L_BC_POPCNT,
            [BC_FADD] = __extension__ &&L_BC_FADD,
            [BC_FSUB] = __extension__ &&L_BC_FSUB,
            [BC_FMUL] = __extension__ &&L_BC_FMUL,
            [BC_FDIV] = __extension__ &&L_BC_FDIV,
            [BC_FNEG] = __extension__ &&L_BC_FNEG,
            [BC_ICMP] = __extension__ &&L_BC_ICMP,
            [BC_FCMP] = __extension__ &&L_BC_FCMP,
            [BC_SEXT] = __extension__ &&L_BC_SEXT,
            [BC_ZEXT] = __extension__ &&L_BC_ZEXT,
            [BC_TRUNC] = __extension__ &&L_BC_TRUNC,
            [BC_FEXT] = __extension__ &&L_BC_FEXT,
            [BC_FTRUNC] = __extension__ &&L_BC_FTRUNC,
            [BC_SITOFP] = __extension__ &&L_BC_SITOFP,
            [BC_UITOFP] = __extension__ &&L_BC_UITOFP,
            [BC_FPTOSI] = __extension__ &&L_BC_FPTOSI,
            [BC_FPTOUI] = __extension__ &&L_BC_FPTOUI,
            [BC_PTRTOINT] = __extension__ &&L_BC_PTRTOINT,
            [BC_INTTOPTR] = __extension__ &&L_BC_INTTOPTR,
            [BC_SELECT] = __extension__ &&L_BC_SELECT,
            [BC_CALL] = __extension__ &&L_BC_CALL,
            [BC_VA_START] = __extension__ &&L_BC_VA_START,
            [BC_VA_ARG] = __extension__ &&L_BC_VA_ARG,
            [BC_CAS] = __extension__ &&L_BC_CAS,
            [BC_ATOMIC_LOAD] = __extension__ &&L_BC_ATOMIC_LOAD,
            [BC_ATOMIC_STORE] = __extension__ &&L_BC_ATOMIC_STORE,
            [BC_ATOMIC_RMW] = __extension__ &&L_BC_ATOMIC_RMW,
            [BC_ATOMIC_LOAD16] = __extension__ &&L_BC_ATOMIC_LOAD16,
            [BC_ATOMIC_STORE16] = __extension__ &&L_BC_ATOMIC_STORE16,
            [BC_ATOMIC_CAS16] = __extension__ &&L_BC_ATOMIC_CAS16,
            [BC_FENCE] = __extension__ &&L_BC_FENCE,
            [BC_VSPLAT] = __extension__ &&L_BC_VSPLAT,
            [BC_VLOAD] = __extension__ &&L_BC_VLOAD,
            [BC_VSTORE] = __extension__ &&L_BC_VSTORE,
            [BC_VADD] = __extension__ &&L_BC_VADD,
            [BC_VSUB] = __extension__ &&L_BC_VSUB,
            [BC_VMUL] = __extension__ &&L_BC_VMUL,
            [BC_VFDIV] = __extension__ &&L_BC_VFDIV,
            [BC_VAND] = __extension__ &&L_BC_VAND,
            [BC_VOR] = __extension__ &&L_BC_VOR,
            [BC_VXOR] = __extension__ &&L_BC_VXOR,
            [BC_VSMIN] = __extension__ &&L_BC_VSMIN,
            [BC_VSMAX] = __extension__ &&L_BC_VSMAX,
            [BC_VUMIN] = __extension__ &&L_BC_VUMIN,
            [BC_VUMAX] = __extension__ &&L_BC_VUMAX,
            [BC_VCMP] = __extension__ &&L_BC_VCMP,
            [BC_VSELECT] = __extension__ &&L_BC_VSELECT,
            [BC_VMOVMASK] = __extension__ &&L_BC_VMOVMASK,
            [BC_VPACK] = __extension__ &&L_BC_VPACK,
            [BC_VSADDLP] = __extension__ &&L_BC_VSADDLP,
            [BC_VSMUL_SUM] = __extension__ &&L_BC_VSMUL_SUM,
            [BC_VREDUCE_ADD] = __extension__ &&L_BC_VREDUCE_ADD,
            [BC_VREDUCE_AND] = __extension__ &&L_BC_VREDUCE_AND,
            [BC_VREDUCE_OR] = __extension__ &&L_BC_VREDUCE_OR,
            [BC_VREDUCE_XOR] = __extension__ &&L_BC_VREDUCE_XOR,
            [BC_VREDUCE_SMIN] = __extension__ &&L_BC_VREDUCE_SMIN,
            [BC_VREDUCE_SMAX] = __extension__ &&L_BC_VREDUCE_SMAX,
            [BC_VREDUCE_UMIN] = __extension__ &&L_BC_VREDUCE_UMIN,
            [BC_VREDUCE_UMAX] = __extension__ &&L_BC_VREDUCE_UMAX,
            [BC_VBITCAST] = __extension__ &&L_BC_VBITCAST,
            [BC_VSHUFFLE] = __extension__ &&L_BC_VSHUFFLE,
            [BC_VEXT] = __extension__ &&L_BC_VEXT,
            [BC_VSHIFT] = __extension__ &&L_BC_VSHIFT,
            [BC_CRC32] = __extension__ &&L_BC_CRC32,
            [BC_JMP] = __extension__ &&L_BC_JMP,
            [BC_BR] = __extension__ &&L_BC_BR,
            [BC_BR_ICMP64] = __extension__ &&L_BC_BR_ICMP64,
            [BC_BR_ICMP32] = __extension__ &&L_BC_BR_ICMP32,
            [BC_FOR_STEP64] = __extension__ &&L_BC_FOR_STEP64,
            [BC_FOR_STEP32] = __extension__ &&L_BC_FOR_STEP32,
            [BC_FOR_SLT64] = __extension__ &&L_BC_FOR_SLT64,
            [BC_FOR_SLE64] = __extension__ &&L_BC_FOR_SLE64,
            [BC_FOR_SLT32] = __extension__ &&L_BC_FOR_SLT32,
            [BC_FOR_SLE32] = __extension__ &&L_BC_FOR_SLE32,
            [BC_SWITCH] = __extension__ &&L_BC_SWITCH,
            [BC_INDIRECT_BR] = __extension__ &&L_BC_INDIRECT_BR,
            [BC_RET] = __extension__ &&L_BC_RET,
            [BC_TRAP] = __extension__ &&L_BC_TRAP,
            [BC_UNREACHABLE] = __extension__ &&L_BC_UNREACHABLE,
            [BC_DEBUG_LINE] = __extension__ &&L_BC_DEBUG_LINE,
            [BC_MOV64] = __extension__ &&L_BC_MOV64,
            [BC_LOAD8] = __extension__ &&L_BC_LOAD8,
            [BC_LOAD16] = __extension__ &&L_BC_LOAD16,
            [BC_LOAD32] = __extension__ &&L_BC_LOAD32,
            [BC_LOAD64] = __extension__ &&L_BC_LOAD64,
            [BC_LOAD_PTR] = __extension__ &&L_BC_LOAD_PTR,
            [BC_STORE8] = __extension__ &&L_BC_STORE8,
            [BC_STORE16] = __extension__ &&L_BC_STORE16,
            [BC_STORE32] = __extension__ &&L_BC_STORE32,
            [BC_STORE64] = __extension__ &&L_BC_STORE64,
            [BC_STORE_PTR] = __extension__ &&L_BC_STORE_PTR,
            [BC_ADD64] = __extension__ &&L_BC_ADD64,
            [BC_SUB64] = __extension__ &&L_BC_SUB64,
            [BC_MUL64] = __extension__ &&L_BC_MUL64,
            [BC_UMULH64] = __extension__ &&L_BC_UMULH64,
            [BC_SMULH64] = __extension__ &&L_BC_SMULH64,
            [BC_AND64] = __extension__ &&L_BC_AND64,
            [BC_OR64] = __extension__ &&L_BC_OR64,
            [BC_XOR64] = __extension__ &&L_BC_XOR64,
            [BC_SHL64] = __extension__ &&L_BC_SHL64,
            [BC_LSHR64] = __extension__ &&L_BC_LSHR64,
            [BC_ASHR64] = __extension__ &&L_BC_ASHR64,
            [BC_ADD64_IMM] = __extension__ &&L_BC_ADD64_IMM,
            [BC_MUL64_IMM] = __extension__ &&L_BC_MUL64_IMM,
            [BC_AND64_IMM] = __extension__ &&L_BC_AND64_IMM,
            [BC_XOR64_IMM] = __extension__ &&L_BC_XOR64_IMM,
            [BC_SHL64_IMM] = __extension__ &&L_BC_SHL64_IMM,
            [BC_LSHR64_IMM] = __extension__ &&L_BC_LSHR64_IMM,
            [BC_ASHR64_IMM] = __extension__ &&L_BC_ASHR64_IMM,
            [BC_ADD32] = __extension__ &&L_BC_ADD32,
            [BC_SUB32] = __extension__ &&L_BC_SUB32,
            [BC_MUL32] = __extension__ &&L_BC_MUL32,
            [BC_AND32] = __extension__ &&L_BC_AND32,
            [BC_OR32] = __extension__ &&L_BC_OR32,
            [BC_XOR32] = __extension__ &&L_BC_XOR32,
            [BC_SHL32] = __extension__ &&L_BC_SHL32,
            [BC_LSHR32] = __extension__ &&L_BC_LSHR32,
            [BC_ASHR32] = __extension__ &&L_BC_ASHR32,
            [BC_ADD32_IMM] = __extension__ &&L_BC_ADD32_IMM,
            [BC_MUL32_IMM] = __extension__ &&L_BC_MUL32_IMM,
            [BC_SHL32_IMM] = __extension__ &&L_BC_SHL32_IMM,
            [BC_LSHR32_IMM] = __extension__ &&L_BC_LSHR32_IMM,
            [BC_ASHR32_IMM] = __extension__ &&L_BC_ASHR32_IMM
        };
        if (entry_frame_top == UINT32_MAX) {
            /* Eagerly prebuild immutable threaded_code for all defined functions before sharing! */
            for (uint32_t pfi = 0u; pfi < im->func_count; pfi++) {
                ZeusInterpFunc *pfn = &im->funcs[pfi];
                if (!pfn->is_defined || pfn->code_count == 0u || pfn->threaded_code != NULL) {
                    continue;
                }
                ZeusThreadedInst *ptc = ZEUS_ARENA_ALLOC_ARRAY(&im->arena, ZeusThreadedInst, pfn->code_count);
                if (ptc == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
                for (uint32_t ti = 0u; ti < pfn->code_count; ti++) {
                    const ZeusBcInst *bi = &pfn->code[ti];
                    ptc[ti].handler = (bi->op < (uint8_t)BC_OP_COUNT)
                                          ? k_vm_disp[bi->op]
                                          : (__extension__ &&L_VM_DEFAULT);
                    ptc[ti].dst = bi->dst;
                    ptc[ti].a = bi->a;
                    ptc[ti].b = bi->b;
                    ptc[ti].type = bi->type;
                    ptc[ti].cmp = bi->cmp;
                    ptc[ti].flags = bi->flags;
                    ptc[ti].op = bi->op;
                    if (bi->op == (uint8_t)BC_JMP && bi->a < pfn->code_count) {
                        ptc[ti].target = &ptc[bi->a];
                    } else if ((bi->op == (uint8_t)BC_BR_ICMP64 || bi->op == (uint8_t)BC_BR_ICMP32 ||
                                bi->op == (uint8_t)BC_FOR_STEP64 || bi->op == (uint8_t)BC_FOR_STEP32 ||
                                bi->op == (uint8_t)BC_FOR_SLT64 || bi->op == (uint8_t)BC_FOR_SLE64 ||
                                bi->op == (uint8_t)BC_FOR_SLT32 || bi->op == (uint8_t)BC_FOR_SLE32) &&
                               bi->dst < pfn->code_count) {
                        ptc[ti].target = &ptc[bi->dst];
                    } else {
                        ptc[ti].target = NULL;
                    }
                }
                pfn->threaded_code = ptc;
            }
            return ZEUS_OK;
        }
        ZeusThreadedInst *tcode = (ZeusThreadedInst *)fn->threaded_code;
        if (tcode == NULL && fn->code_count > 0u) {
            if (im->shared_program) { status = ZEUS_ERR_JIT; goto done; }
            tcode = ZEUS_ARENA_ALLOC_ARRAY(&im->arena, ZeusThreadedInst, fn->code_count);
            if (tcode == NULL) { status = ZEUS_ERR_OUT_OF_MEMORY; goto done; }
            for (uint32_t ti = 0u; ti < fn->code_count; ti++) {
                const ZeusBcInst *bi = &code[ti];
                tcode[ti].handler = (bi->op < (uint8_t)BC_OP_COUNT)
                                        ? k_vm_disp[bi->op]
                                        : (__extension__ &&L_VM_DEFAULT);
                tcode[ti].dst = bi->dst;
                tcode[ti].a = bi->a;
                tcode[ti].b = bi->b;
                tcode[ti].type = bi->type;
                tcode[ti].cmp = bi->cmp;
                tcode[ti].flags = bi->flags;
                tcode[ti].op = bi->op;
                if (bi->op == (uint8_t)BC_JMP && bi->a < fn->code_count) {
                    tcode[ti].target = &tcode[bi->a];
                } else if ((bi->op == (uint8_t)BC_BR_ICMP64 || bi->op == (uint8_t)BC_BR_ICMP32 ||
                            bi->op == (uint8_t)BC_FOR_STEP64 || bi->op == (uint8_t)BC_FOR_STEP32 ||
                            bi->op == (uint8_t)BC_FOR_SLT64 || bi->op == (uint8_t)BC_FOR_SLE64 ||
                            bi->op == (uint8_t)BC_FOR_SLT32 || bi->op == (uint8_t)BC_FOR_SLE32) &&
                           bi->dst < fn->code_count) {
                    tcode[ti].target = &tcode[bi->dst];
                } else {
                    tcode[ti].target = NULL;
                }
            }
            fn->threaded_code = tcode;
        }
        const ZeusThreadedInst *ins = tcode + fr->pc;
        const ZeusThreadedInst *blk_start = ins;
#define VM_CASE(op) L_##op:
#define VM_DEFAULT() L_VM_DEFAULT:
#define VM_NEXT() do { ++ins; __asm__ volatile("" : : "i"(__LINE__)); goto *ins->handler; } while (0)
#define VM_JUMP(target_pc) do { ins = tcode + (target_pc); blk_start = ins; __asm__ volatile("" : : "i"(__LINE__)); goto *ins->handler; } while (0)
#define VM_JUMP_TGT() do { ins = ins->target; blk_start = ins; __asm__ volatile("" : : "i"(__LINE__)); goto *ins->handler; } while (0)
#define VM_CUR_PC() ((uint32_t)(ins - tcode) + 1u)
#define VM_CUR_BC_INST() (&code[(size_t)(ins - tcode)])
#else
        const ZeusBcInst *ip = code + fr->pc;
        const ZeusBcInst *blk_start = ip;
        const ZeusBcInst *ins;
#define VM_CASE(op) case op:
#define VM_DEFAULT() default:
#define VM_NEXT() break
#define VM_JUMP(target_pc) do { ip = code + (target_pc); blk_start = ip; } while (0)
#define VM_JUMP_TGT() do { ip = code + ins->dst; blk_start = ip; } while (0)
#define VM_CUR_PC() ((uint32_t)(ip - code))
#define VM_CUR_BC_INST() (ins)
#endif
#define VM_TY ((ZeusIrType)ins->type)

#if VM_USE_THREADED
        goto *ins->handler;
#else
        for (;;) {
            ins = ip++;

            switch ((ZeusBcOp)ins->op) {
#endif
                VM_CASE(BC_NOP)
                    VM_NEXT();

                VM_CASE(BC_MOV64)
                    regs[ins->dst].u64[0] = regs[ins->a].u64[0];
                    VM_NEXT();

                VM_CASE(BC_MOV)
                    regs[ins->dst] = regs[ins->a];
                    VM_NEXT();

                /* Specialized fast-path scalar loads & stores */
                VM_CASE(BC_LOAD64) {
                    const void *p = regs[ins->a].ptr;
                    if (p == NULL) {
                        if (trap_null) { goto null_trap; }
                        regs[ins->dst].u64[0] = 0u;
                        VM_NEXT();
                    }
                    VM_CHECK_MEM(p, 8u, false);
                    uint64_t v = 0u;
                    memcpy(&v, p, 8u);
                    regs[ins->dst].u64[0] = v;
                    VM_NEXT();
                }
                VM_CASE(BC_LOAD32) {
                    const void *p = regs[ins->a].ptr;
                    if (p == NULL) {
                        if (trap_null) { goto null_trap; }
                        regs[ins->dst].u64[0] = 0u;
                        VM_NEXT();
                    }
                    VM_CHECK_MEM(p, 4u, false);
                    uint32_t v = 0u;
                    memcpy(&v, p, 4u);
                    regs[ins->dst].u64[0] = v;
                    VM_NEXT();
                }
                VM_CASE(BC_LOAD16) {
                    const void *p = regs[ins->a].ptr;
                    if (p == NULL) {
                        if (trap_null) { goto null_trap; }
                        regs[ins->dst].u64[0] = 0u;
                        VM_NEXT();
                    }
                    VM_CHECK_MEM(p, 2u, false);
                    uint16_t v = 0u;
                    memcpy(&v, p, 2u);
                    regs[ins->dst].u64[0] = v;
                    VM_NEXT();
                }
                VM_CASE(BC_LOAD8) {
                    const void *p = regs[ins->a].ptr;
                    if (p == NULL) {
                        if (trap_null) { goto null_trap; }
                        regs[ins->dst].u64[0] = 0u;
                        VM_NEXT();
                    }
                    VM_CHECK_MEM(p, 1u, false);
                    uint8_t v = 0u;
                    memcpy(&v, p, 1u);
                    regs[ins->dst].u64[0] = v;
                    VM_NEXT();
                }
                VM_CASE(BC_LOAD_PTR) {
                    const void *p = regs[ins->a].ptr;
                    if (p == NULL) {
                        if (trap_null) { goto null_trap; }
                        regs[ins->dst].ptr = NULL;
                        VM_NEXT();
                    }
                    VM_CHECK_MEM(p, sizeof(void *), false);
                    void *rp = NULL;
                    memcpy(&rp, p, sizeof(rp));
                    regs[ins->dst].ptr = rp;
                    VM_NEXT();
                }
                VM_CASE(BC_STORE64) {
                    void *p = regs[ins->a].ptr;
                    if (p == NULL) {
                        if (trap_null) { goto null_trap; }
                        VM_NEXT();
                    }
                    VM_CHECK_MEM(p, 8u, true);
                    uint64_t v = regs[ins->b].u64[0];
                    memcpy(p, &v, 8u);
                    VM_NEXT();
                }
                VM_CASE(BC_STORE32) {
                    void *p = regs[ins->a].ptr;
                    if (p == NULL) {
                        if (trap_null) { goto null_trap; }
                        VM_NEXT();
                    }
                    VM_CHECK_MEM(p, 4u, true);
                    uint32_t v = (uint32_t)regs[ins->b].u64[0];
                    memcpy(p, &v, 4u);
                    VM_NEXT();
                }
                VM_CASE(BC_STORE16) {
                    void *p = regs[ins->a].ptr;
                    if (p == NULL) {
                        if (trap_null) { goto null_trap; }
                        VM_NEXT();
                    }
                    VM_CHECK_MEM(p, 2u, true);
                    uint16_t v = (uint16_t)regs[ins->b].u64[0];
                    memcpy(p, &v, 2u);
                    VM_NEXT();
                }
                VM_CASE(BC_STORE8) {
                    void *p = regs[ins->a].ptr;
                    if (p == NULL) {
                        if (trap_null) { goto null_trap; }
                        VM_NEXT();
                    }
                    VM_CHECK_MEM(p, 1u, true);
                    uint8_t v = (uint8_t)regs[ins->b].u64[0];
                    memcpy(p, &v, 1u);
                    VM_NEXT();
                }
                VM_CASE(BC_STORE_PTR) {
                    void *p = regs[ins->a].ptr;
                    if (p == NULL) {
                        if (trap_null) { goto null_trap; }
                        VM_NEXT();
                    }
                    VM_CHECK_MEM(p, sizeof(void *), true);
                    void *vp = regs[ins->b].ptr;
                    memcpy(p, &vp, sizeof(vp));
                    VM_NEXT();
                }

                /* Specialized fast-path 64-bit & 32-bit integer ALU */
                VM_CASE(BC_ADD64)
                    regs[ins->dst].u64[0] = regs[ins->a].u64[0] + regs[ins->b].u64[0];
                    VM_NEXT();
                VM_CASE(BC_SUB64)
                    regs[ins->dst].u64[0] = regs[ins->a].u64[0] - regs[ins->b].u64[0];
                    VM_NEXT();
                VM_CASE(BC_MUL64)
                    regs[ins->dst].u64[0] = regs[ins->a].u64[0] * regs[ins->b].u64[0];
                    VM_NEXT();
                VM_CASE(BC_UMULH64)
                    regs[ins->dst].u64[0] = vm_umulh64(regs[ins->a].u64[0], regs[ins->b].u64[0]);
                    VM_NEXT();
                VM_CASE(BC_SMULH64)
                    regs[ins->dst].u64[0] = vm_smulh64(regs[ins->a].u64[0], regs[ins->b].u64[0]);
                    VM_NEXT();
                VM_CASE(BC_AND64)
                    regs[ins->dst].u64[0] = regs[ins->a].u64[0] & regs[ins->b].u64[0];
                    VM_NEXT();
                VM_CASE(BC_OR64)
                    regs[ins->dst].u64[0] = regs[ins->a].u64[0] | regs[ins->b].u64[0];
                    VM_NEXT();
                VM_CASE(BC_XOR64)
                    regs[ins->dst].u64[0] = regs[ins->a].u64[0] ^ regs[ins->b].u64[0];
                    VM_NEXT();
                VM_CASE(BC_SHL64)
                    regs[ins->dst].u64[0] = regs[ins->a].u64[0] << (regs[ins->b].u64[0] & 63u);
                    VM_NEXT();
                VM_CASE(BC_LSHR64)
                    regs[ins->dst].u64[0] = regs[ins->a].u64[0] >> (regs[ins->b].u64[0] & 63u);
                    VM_NEXT();
                VM_CASE(BC_ASHR64)
                    regs[ins->dst].u64[0] = ashr64_u(regs[ins->a].u64[0], (uint32_t)(regs[ins->b].u64[0] & 63u));
                    VM_NEXT();
                VM_CASE(BC_ADD64_IMM)
                    regs[ins->dst].u64[0] = regs[ins->a].u64[0] + (uint64_t)(int64_t)(int32_t)ins->b;
                    VM_NEXT();
                VM_CASE(BC_MUL64_IMM)
                    regs[ins->dst].u64[0] = regs[ins->a].u64[0] * (uint64_t)(int64_t)(int32_t)ins->b;
                    VM_NEXT();
                VM_CASE(BC_AND64_IMM)
                    regs[ins->dst].u64[0] = regs[ins->a].u64[0] & (uint64_t)(int64_t)(int32_t)ins->b;
                    VM_NEXT();
                VM_CASE(BC_XOR64_IMM)
                    regs[ins->dst].u64[0] = regs[ins->a].u64[0] ^ (uint64_t)(int64_t)(int32_t)ins->b;
                    VM_NEXT();
                VM_CASE(BC_SHL64_IMM)
                    regs[ins->dst].u64[0] = regs[ins->a].u64[0] << ins->b;
                    VM_NEXT();
                VM_CASE(BC_LSHR64_IMM)
                    regs[ins->dst].u64[0] = regs[ins->a].u64[0] >> ins->b;
                    VM_NEXT();
                VM_CASE(BC_ASHR64_IMM)
                    regs[ins->dst].u64[0] = ashr64_u(regs[ins->a].u64[0], ins->b);
                    VM_NEXT();

                VM_CASE(BC_ADD32)
                    regs[ins->dst].u64[0] = (uint32_t)regs[ins->a].u64[0] + (uint32_t)regs[ins->b].u64[0];
                    VM_NEXT();
                VM_CASE(BC_SUB32)
                    regs[ins->dst].u64[0] = (uint32_t)regs[ins->a].u64[0] - (uint32_t)regs[ins->b].u64[0];
                    VM_NEXT();
                VM_CASE(BC_MUL32)
                    regs[ins->dst].u64[0] = (uint32_t)regs[ins->a].u64[0] * (uint32_t)regs[ins->b].u64[0];
                    VM_NEXT();
                VM_CASE(BC_AND32)
                    regs[ins->dst].u64[0] = (uint32_t)regs[ins->a].u64[0] & (uint32_t)regs[ins->b].u64[0];
                    VM_NEXT();
                VM_CASE(BC_OR32)
                    regs[ins->dst].u64[0] = (uint32_t)regs[ins->a].u64[0] | (uint32_t)regs[ins->b].u64[0];
                    VM_NEXT();
                VM_CASE(BC_XOR32)
                    regs[ins->dst].u64[0] = (uint32_t)regs[ins->a].u64[0] ^ (uint32_t)regs[ins->b].u64[0];
                    VM_NEXT();
                VM_CASE(BC_SHL32)
                    regs[ins->dst].u64[0] = (uint32_t)regs[ins->a].u64[0] << (regs[ins->b].u64[0] & 31u);
                    VM_NEXT();
                VM_CASE(BC_LSHR32)
                    regs[ins->dst].u64[0] = (uint32_t)regs[ins->a].u64[0] >> (regs[ins->b].u64[0] & 31u);
                    VM_NEXT();
                VM_CASE(BC_ASHR32)
                    regs[ins->dst].u64[0] = ashr32_u((uint32_t)regs[ins->a].u64[0], (uint32_t)(regs[ins->b].u64[0] & 31u));
                    VM_NEXT();
                VM_CASE(BC_ADD32_IMM)
                    regs[ins->dst].u64[0] = (uint32_t)regs[ins->a].u64[0] + ins->b;
                    VM_NEXT();
                VM_CASE(BC_MUL32_IMM)
                    regs[ins->dst].u64[0] = (uint32_t)regs[ins->a].u64[0] * ins->b;
                    VM_NEXT();
                VM_CASE(BC_SHL32_IMM)
                    regs[ins->dst].u64[0] = (uint32_t)regs[ins->a].u64[0] << ins->b;
                    VM_NEXT();
                VM_CASE(BC_LSHR32_IMM)
                    regs[ins->dst].u64[0] = (uint32_t)regs[ins->a].u64[0] >> ins->b;
                    VM_NEXT();
                VM_CASE(BC_ASHR32_IMM)
                    regs[ins->dst].u64[0] = ashr32_u((uint32_t)regs[ins->a].u64[0], ins->b);
                    VM_NEXT();

                /* Fused compare-and-branch & fused loop step */
                VM_CASE(BC_BR_ICMP64)
                    VM_CHARGE_STEPS();
                    if (vm_eval_icmp64(ins->cmp, regs[ins->a].u64[0], regs[ins->b].u64[0])) {
                        VM_JUMP_TGT();
                    }
                    VM_NEXT();
                VM_CASE(BC_BR_ICMP32)
                    VM_CHARGE_STEPS();
                    if (vm_eval_icmp32(ins->cmp, (uint32_t)regs[ins->a].u64[0], (uint32_t)regs[ins->b].u64[0])) {
                        VM_JUMP_TGT();
                    }
                    VM_NEXT();
                VM_CASE(BC_FOR_STEP64) {
                    VM_CHARGE_STEPS();
                    uint64_t next_v = regs[ins->a].u64[0] + (uint64_t)(int64_t)(int8_t)ins->flags;
                    regs[ins->a].u64[0] = next_v;
                    if (vm_eval_icmp64(ins->cmp, next_v, regs[ins->b].u64[0])) {
                        VM_JUMP_TGT();
                    }
                    VM_NEXT();
                }
                VM_CASE(BC_FOR_STEP32) {
                    VM_CHARGE_STEPS();
                    uint32_t next_v = (uint32_t)regs[ins->a].u64[0] + (uint32_t)(int32_t)(int8_t)ins->flags;
                    regs[ins->a].u64[0] = next_v;
                    if (vm_eval_icmp32(ins->cmp, next_v, (uint32_t)regs[ins->b].u64[0])) {
                        VM_JUMP_TGT();
                    }
                    VM_NEXT();
                }
                VM_CASE(BC_FOR_SLT64) {
                    VM_CHARGE_STEPS();
                    int64_t next_v = (int64_t)(regs[ins->a].u64[0] + (uint64_t)(int64_t)(int8_t)ins->flags);
                    regs[ins->a].i64[0] = next_v;
                    if (next_v < regs[ins->b].i64[0]) {
                        VM_JUMP_TGT();
                    }
                    VM_NEXT();
                }
                VM_CASE(BC_FOR_SLE64) {
                    VM_CHARGE_STEPS();
                    int64_t next_v = (int64_t)(regs[ins->a].u64[0] + (uint64_t)(int64_t)(int8_t)ins->flags);
                    regs[ins->a].i64[0] = next_v;
                    if (next_v <= regs[ins->b].i64[0]) {
                        VM_JUMP_TGT();
                    }
                    VM_NEXT();
                }
                VM_CASE(BC_FOR_SLT32) {
                    VM_CHARGE_STEPS();
                    int32_t next_v = (int32_t)((uint32_t)regs[ins->a].u64[0] + (uint32_t)(int32_t)(int8_t)ins->flags);
                    regs[ins->a].u64[0] = (uint32_t)next_v;
                    if (next_v < (int32_t)(uint32_t)regs[ins->b].u64[0]) {
                        VM_JUMP_TGT();
                    }
                    VM_NEXT();
                }
                VM_CASE(BC_FOR_SLE32) {
                    VM_CHARGE_STEPS();
                    int32_t next_v = (int32_t)((uint32_t)regs[ins->a].u64[0] + (uint32_t)(int32_t)(int8_t)ins->flags);
                    regs[ins->a].u64[0] = (uint32_t)next_v;
                    if (next_v <= (int32_t)(uint32_t)regs[ins->b].u64[0]) {
                        VM_JUMP_TGT();
                    }
                    VM_NEXT();
                }

                VM_CASE(BC_CONST_U64)
                    regs[ins->dst].u64[0] = fn->const_u64[ins->a];
                    regs[ins->dst].u64[1] = 0u;
                    VM_NEXT();

                VM_CASE(BC_CONST_F64) {
                    double dv = 0.0;
                    memcpy(&dv, &fn->const_u64[ins->a], sizeof(dv));
                    regs[ins->dst].u64[0] = 0u;
                    regs[ins->dst].u64[1] = 0u;
                    if (VM_TY == IR_F32) { regs[ins->dst].f32[0] = (float)dv; }
                    else { regs[ins->dst].f64[0] = dv; }
                    VM_NEXT();
                }

                VM_CASE(BC_ADDR_PTR)
                    regs[ins->dst].u64[1] = 0u;
                    regs[ins->dst].ptr = ptr_pool[ins->a];
                    VM_NEXT();

                VM_CASE(BC_ALLOCA)
                    regs[ins->dst].u64[1] = 0u;
                    regs[ins->dst].ptr = frame_sp + ins->a;
                    VM_NEXT();

                VM_CASE(BC_DYN_ALLOCA) {
                    uint64_t sz = regs[ins->a].u64[0];
                    uint64_t aligned = 0u;
                    if (!zeus_align_up_u64(sz > 0u ? sz : 1u, 16u, &aligned) ||
                        im->stack_top > eff_stack_cap ||
                        aligned > (uint64_t)(eff_stack_cap - im->stack_top)) {
                        status = ZEUS_ERR_LIMIT;
                        goto done;
                    }
                    regs[ins->dst].u64[1] = 0u;
                    regs[ins->dst].ptr = im->stack_mem + im->stack_top;
                    im->stack_top += (size_t)aligned;
                    VM_NEXT();
                }

                VM_CASE(BC_FRAME_ADDR)
                    regs[ins->dst].u64[1] = 0u;
                    regs[ins->dst].ptr = frame_sp;
                    VM_NEXT();

                VM_CASE(BC_ARG_SCALAR)
                    if (ins->a < fr->incoming_argc) {
                        regs[ins->dst] = fr->incoming_args[ins->a];
                    } else {
                        memset(&regs[ins->dst], 0, sizeof(ZeusVmReg));
                    }
                    VM_NEXT();

                VM_CASE(BC_ARG_AGG)
                    if (ins->a < fr->incoming_argc &&
                        regs[ins->dst].ptr != NULL &&
                        fr->incoming_args[ins->a].ptr != NULL) {
                        size_t ag_sz = (size_t)fn->const_u64[ins->b];
                        if (ag_sz > 0u) {
                            VM_CHECK_MEM(regs[ins->dst].ptr, ag_sz, true);
                            VM_CHECK_MEM(fr->incoming_args[ins->a].ptr, ag_sz, false);
                            memcpy(regs[ins->dst].ptr, fr->incoming_args[ins->a].ptr, ag_sz);
                        }
                    }
                    VM_NEXT();

                VM_CASE(BC_LOAD) {
                    size_t ssz = vm_scalar_size(VM_TY);
                    if (ssz == 0u) { goto mem_trap; }
                    if (regs[ins->a].ptr == NULL && trap_null) { goto null_trap; }
                    if (regs[ins->a].ptr != NULL) { VM_CHECK_MEM(regs[ins->a].ptr, ssz, false); }
                    vm_load_scalar(regs[ins->a].ptr, VM_TY, &regs[ins->dst]);
                    VM_NEXT();
                }

                VM_CASE(BC_STORE) {
                    size_t ssz = vm_scalar_size(VM_TY);
                    if (ssz == 0u) { goto mem_trap; }
                    if (regs[ins->a].ptr == NULL && trap_null) { goto null_trap; }
                    if (regs[ins->a].ptr != NULL) { VM_CHECK_MEM(regs[ins->a].ptr, ssz, true); }
                    vm_store_scalar(regs[ins->a].ptr, VM_TY, &regs[ins->b]);
                    VM_NEXT();
                }

                VM_CASE(BC_ADD)
                    regs[ins->dst].u64[0] = mask_u64(VM_TY, regs[ins->a].u64[0] + regs[ins->b].u64[0]);
                    VM_NEXT();
                VM_CASE(BC_SUB)
                    regs[ins->dst].u64[0] = mask_u64(VM_TY, regs[ins->a].u64[0] - regs[ins->b].u64[0]);
                    VM_NEXT();
                VM_CASE(BC_MUL)
                    regs[ins->dst].u64[0] = mask_u64(VM_TY, regs[ins->a].u64[0] * regs[ins->b].u64[0]);
                    VM_NEXT();
                VM_CASE(BC_SDIV) {
                    int64_t la = sext_i64(VM_TY, regs[ins->a].u64[0]);
                    int64_t lb = sext_i64(VM_TY, regs[ins->b].u64[0]);
                    if (lb == 0) {
                        if (dbg_on) { fr->pc = VM_CUR_PC() - 1u; (void)vm_fire_debug_hook(im, ZEUS_DBG_EV_TRAP, "integer division by zero", frames, depth); }
                        status = ZEUS_ERR_TRAP; goto done;
                    }
                    if (la == INT64_MIN && lb == -1) {
                        regs[ins->dst].u64[0] = (uint64_t)la;
                    } else {
                        regs[ins->dst].u64[0] = mask_u64(VM_TY, (uint64_t)(la / lb));
                    }
                    VM_NEXT();
                }
                VM_CASE(BC_UDIV) {
                    uint64_t la = mask_u64(VM_TY, regs[ins->a].u64[0]);
                    uint64_t lb = mask_u64(VM_TY, regs[ins->b].u64[0]);
                    if (lb == 0u) {
                        if (dbg_on) { fr->pc = VM_CUR_PC() - 1u; (void)vm_fire_debug_hook(im, ZEUS_DBG_EV_TRAP, "integer division by zero", frames, depth); }
                        status = ZEUS_ERR_TRAP; goto done;
                    }
                    regs[ins->dst].u64[0] = mask_u64(VM_TY, la / lb);
                    VM_NEXT();
                }
                VM_CASE(BC_SREM) {
                    int64_t la = sext_i64(VM_TY, regs[ins->a].u64[0]);
                    int64_t lb = sext_i64(VM_TY, regs[ins->b].u64[0]);
                    if (lb == 0) {
                        if (dbg_on) { fr->pc = VM_CUR_PC() - 1u; (void)vm_fire_debug_hook(im, ZEUS_DBG_EV_TRAP, "integer remainder by zero", frames, depth); }
                        status = ZEUS_ERR_TRAP; goto done;
                    }
                    if (la == INT64_MIN && lb == -1) {
                        regs[ins->dst].u64[0] = 0u;
                    } else {
                        regs[ins->dst].u64[0] = mask_u64(VM_TY, (uint64_t)(la % lb));
                    }
                    VM_NEXT();
                }
                VM_CASE(BC_UREM) {
                    uint64_t la = mask_u64(VM_TY, regs[ins->a].u64[0]);
                    uint64_t lb = mask_u64(VM_TY, regs[ins->b].u64[0]);
                    if (lb == 0u) {
                        if (dbg_on) { fr->pc = VM_CUR_PC() - 1u; (void)vm_fire_debug_hook(im, ZEUS_DBG_EV_TRAP, "integer remainder by zero", frames, depth); }
                        status = ZEUS_ERR_TRAP; goto done;
                    }
                    regs[ins->dst].u64[0] = mask_u64(VM_TY, la % lb);
                    VM_NEXT();
                }
                VM_CASE(BC_AND)
                    regs[ins->dst].u64[0] = mask_u64(VM_TY, regs[ins->a].u64[0] & regs[ins->b].u64[0]);
                    VM_NEXT();
                VM_CASE(BC_OR)
                    regs[ins->dst].u64[0] = mask_u64(VM_TY, regs[ins->a].u64[0] | regs[ins->b].u64[0]);
                    VM_NEXT();
                VM_CASE(BC_XOR)
                    regs[ins->dst].u64[0] = mask_u64(VM_TY, regs[ins->a].u64[0] ^ regs[ins->b].u64[0]);
                    VM_NEXT();
                VM_CASE(BC_SHL) {
                    uint32_t bits = type_bits_u(VM_TY);
                    uint32_t amt = (uint32_t)regs[ins->b].u64[0] & ((bits <= 32u) ? 31u : 63u);
                    regs[ins->dst].u64[0] = mask_u64(VM_TY, mask_u64(VM_TY, regs[ins->a].u64[0]) << amt);
                    VM_NEXT();
                }
                VM_CASE(BC_LSHR) {
                    uint32_t bits = type_bits_u(VM_TY);
                    uint32_t amt = (uint32_t)regs[ins->b].u64[0] & ((bits <= 32u) ? 31u : 63u);
                    regs[ins->dst].u64[0] = mask_u64(VM_TY, mask_u64(VM_TY, regs[ins->a].u64[0]) >> amt);
                    VM_NEXT();
                }
                VM_CASE(BC_ASHR)
                    regs[ins->dst].u64[0] = ashr_u64(VM_TY, regs[ins->a].u64[0], (uint32_t)regs[ins->b].u64[0]);
                    VM_NEXT();
                VM_CASE(BC_ROTR) {
                    uint32_t bits = (VM_TY == IR_I64) ? 64u : 32u;
                    uint32_t amt = (uint32_t)regs[ins->b].u64[0] & (bits - 1u);
                    uint64_t u = mask_u64(VM_TY, regs[ins->a].u64[0]);
                    regs[ins->dst].u64[0] = (amt == 0u)
                                                ? u
                                                : mask_u64(VM_TY, (u >> amt) | (u << (bits - amt)));
                    VM_NEXT();
                }
                VM_CASE(BC_NEG)
                    regs[ins->dst].u64[0] = mask_u64(VM_TY, (uint64_t)(0u - regs[ins->a].u64[0]));
                    VM_NEXT();
                VM_CASE(BC_NOT)
                    regs[ins->dst].u64[0] = mask_u64(VM_TY, ~regs[ins->a].u64[0]);
                    VM_NEXT();
                VM_CASE(BC_CLZ)
                    regs[ins->dst].u64[0] = clz_u64(regs[ins->a].u64[0],
                                                    (ins->flags == (uint8_t)IR_I64) ? 64u : 32u);
                    VM_NEXT();
                VM_CASE(BC_CTZ)
                    regs[ins->dst].u64[0] = ctz_u64(regs[ins->a].u64[0],
                                                    (ins->flags == (uint8_t)IR_I64) ? 64u : 32u);
                    VM_NEXT();
                VM_CASE(BC_BSWAP)
                    regs[ins->dst].u64[0] = bswap_u64(regs[ins->a].u64[0], VM_TY);
                    VM_NEXT();
                VM_CASE(BC_POPCNT)
                    regs[ins->dst].u64[0] = popcnt_u64(regs[ins->a].u64[0],
                                                       (ins->flags == (uint8_t)IR_I64) ? 64u : 32u);
                    VM_NEXT();

                VM_CASE(BC_FADD)
                    if (VM_TY == IR_F32) { regs[ins->dst].f32[0] = regs[ins->a].f32[0] + regs[ins->b].f32[0]; }
                    else { regs[ins->dst].f64[0] = regs[ins->a].f64[0] + regs[ins->b].f64[0]; }
                    VM_NEXT();
                VM_CASE(BC_FSUB)
                    if (VM_TY == IR_F32) { regs[ins->dst].f32[0] = regs[ins->a].f32[0] - regs[ins->b].f32[0]; }
                    else { regs[ins->dst].f64[0] = regs[ins->a].f64[0] - regs[ins->b].f64[0]; }
                    VM_NEXT();
                VM_CASE(BC_FMUL)
                    if (VM_TY == IR_F32) { regs[ins->dst].f32[0] = regs[ins->a].f32[0] * regs[ins->b].f32[0]; }
                    else { regs[ins->dst].f64[0] = regs[ins->a].f64[0] * regs[ins->b].f64[0]; }
                    VM_NEXT();
                VM_CASE(BC_FDIV)
                    if (VM_TY == IR_F32) { regs[ins->dst].f32[0] = regs[ins->a].f32[0] / regs[ins->b].f32[0]; }
                    else { regs[ins->dst].f64[0] = regs[ins->a].f64[0] / regs[ins->b].f64[0]; }
                    VM_NEXT();
                VM_CASE(BC_FNEG)
                    if (VM_TY == IR_F32) { regs[ins->dst].f32[0] = -regs[ins->a].f32[0]; }
                    else { regs[ins->dst].f64[0] = -regs[ins->a].f64[0]; }
                    VM_NEXT();

                VM_CASE(BC_ICMP)
                    regs[ins->dst].u64[0] = vm_eval_icmp((ZeusIrCmp)ins->cmp, VM_TY,
                                                         regs[ins->a].u64[0], regs[ins->b].u64[0])
                                                ? 1u : 0u;
                    VM_NEXT();
                VM_CASE(BC_FCMP)
                    regs[ins->dst].u64[0] = vm_eval_fcmp((ZeusIrCmp)ins->cmp, VM_TY,
                                                         &regs[ins->a], &regs[ins->b])
                                                ? 1u : 0u;
                    VM_NEXT();

                VM_CASE(BC_SEXT)
                    regs[ins->dst].u64[0] = mask_u64(VM_TY, (uint64_t)sext_i64((ZeusIrType)ins->flags,
                                                                            regs[ins->a].u64[0]));
                    VM_NEXT();
                VM_CASE(BC_ZEXT)
                    regs[ins->dst].u64[0] = mask_u64(VM_TY, mask_u64((ZeusIrType)ins->flags,
                                                                  regs[ins->a].u64[0]));
                    VM_NEXT();
                VM_CASE(BC_TRUNC)
                    regs[ins->dst].u64[0] = mask_u64(VM_TY, regs[ins->a].u64[0]);
                    VM_NEXT();
                VM_CASE(BC_FEXT)
                    regs[ins->dst].f64[0] = (double)regs[ins->a].f32[0];
                    VM_NEXT();
                VM_CASE(BC_FTRUNC)
                    regs[ins->dst].f32[0] = (float)regs[ins->a].f64[0];
                    VM_NEXT();
                VM_CASE(BC_SITOFP) {
                    int64_t sv = sext_i64((ZeusIrType)ins->flags, regs[ins->a].u64[0]);
                    if (VM_TY == IR_F32) { regs[ins->dst].f32[0] = (float)sv; }
                    else { regs[ins->dst].f64[0] = (double)sv; }
                    VM_NEXT();
                }
                VM_CASE(BC_UITOFP) {
                    uint64_t uv = mask_u64((ZeusIrType)ins->flags, regs[ins->a].u64[0]);
                    if (VM_TY == IR_F32) { regs[ins->dst].f32[0] = (float)uv; }
                    else { regs[ins->dst].f64[0] = (double)uv; }
                    VM_NEXT();
                }
                VM_CASE(BC_FPTOSI) {
                    double dv = ((ZeusIrType)ins->flags == IR_F32)
                                    ? (double)regs[ins->a].f32[0]
                                    : regs[ins->a].f64[0];
                    int64_t sv = vm_safe_fptosi(dv, VM_TY);
                    regs[ins->dst].u64[0] = mask_u64(VM_TY, (uint64_t)sv);
                    VM_NEXT();
                }
                VM_CASE(BC_FPTOUI) {
                    double dv = ((ZeusIrType)ins->flags == IR_F32)
                                    ? (double)regs[ins->a].f32[0]
                                    : regs[ins->a].f64[0];
                    uint64_t uv = vm_safe_fptoui(dv, VM_TY);
                    regs[ins->dst].u64[0] = mask_u64(VM_TY, uv);
                    VM_NEXT();
                }
                VM_CASE(BC_PTRTOINT)
                    regs[ins->dst].u64[0] = mask_u64(VM_TY, (uint64_t)(uintptr_t)regs[ins->a].ptr);
                    VM_NEXT();
                VM_CASE(BC_INTTOPTR)
                    regs[ins->dst].ptr = (void *)(uintptr_t)regs[ins->a].u64[0];
                    VM_NEXT();

                VM_CASE(BC_SELECT) {
                    uint32_t rb = fn->aux_u32[ins->b];
                    uint32_t rc = fn->aux_u32[ins->b + 1u];
                    regs[ins->dst] = (regs[ins->a].u64[0] != 0u) ? regs[rb] : regs[rc];
                    VM_NEXT();
                }

                VM_CASE(BC_VA_START)
                    if (regs[ins->a].ptr == NULL) {
                        if (trap_null) { goto null_trap; }
                        VM_NEXT();
                    }
                    VM_CHECK_MEM(regs[ins->a].ptr, sizeof(void *), true);
                    {
                        const uint8_t *vp = fr->va_ptr;
                        memcpy(regs[ins->a].ptr, &vp, sizeof(vp));
                    }
                    VM_NEXT();

                VM_CASE(BC_VA_ARG) {
                    uint64_t meta = fn->const_u64[ins->b];
                    bool is_byval = (meta >> 63) != 0u;
                    uint32_t sz = (uint32_t)(meta & 0xffffffffu);
                    uint32_t ek = (uint32_t)((meta >> 61) & 3u);
                    if (regs[ins->a].ptr == NULL) {
                        if (trap_null) { goto null_trap; }
                        memset(&regs[ins->dst], 0, sizeof(ZeusVmReg));
                        VM_NEXT();
                    }
                    VM_CHECK_MEM(regs[ins->a].ptr, sizeof(void *), true);
                    const uint8_t *vp = NULL;
                    memcpy(&vp, regs[ins->a].ptr, sizeof(vp));
                    if (vp == NULL) {
                        if (trap_null) { goto mem_trap; }
                        memset(&regs[ins->dst], 0, sizeof(ZeusVmReg));
                        VM_NEXT();
                    }
                    const uint8_t *va_end = NULL;
                    if (fr->va_ptr != NULL && fr->va_end != NULL &&
                        (uintptr_t)vp >= (uintptr_t)fr->va_ptr &&
                        (uintptr_t)vp <= (uintptr_t)fr->va_end) {
                        va_end = fr->va_end;
                    } else if (!zeus_interp_find_va_end(im, vp, &va_end)) {
                        goto mem_trap;
                    }
                    if (ek == 3u) {
                        uintptr_t up = (uintptr_t)vp;
                        uintptr_t aligned = (up + 15u) & ~(uintptr_t)15u;
                        if (aligned < up || aligned > (uintptr_t)va_end) { goto mem_trap; }
                        vp = (const uint8_t *)aligned;
                    }
                    size_t avail = (size_t)((uintptr_t)va_end - (uintptr_t)vp);
                    if (is_byval) {
                        if ((size_t)sz > avail) { goto mem_trap; }
                        size_t step = 0u;
                        if (!zeus_align_up_size((size_t)sz, 8u, &step)) { goto mem_trap; }
                        if (step == 0u) { step = 8u; }
                        if (step > avail) { goto mem_trap; }
                        uintptr_t pval = (uintptr_t)vp;
                        regs[ins->dst].ptr = (void *)pval;
                        vp += step;
                    } else {
                        size_t ssz = vm_scalar_size(VM_TY);
                        if (ssz == 0u || ssz > 8u || avail < 8u || avail < ssz) { goto mem_trap; }
                        vm_load_scalar(vp, VM_TY, &regs[ins->dst]);
                        vp += 8u;
                    }
                    memcpy(regs[ins->a].ptr, &vp, sizeof(vp));
                    VM_NEXT();
                }

                VM_CASE(BC_ATOMIC_LOAD) {
                    size_t ssz = vm_scalar_size(VM_TY);
                    if (ssz == 0u) { goto mem_trap; }
                    if (regs[ins->a].ptr == NULL && trap_null) { goto null_trap; }
                    if (regs[ins->a].ptr != NULL) { VM_CHECK_MEM(regs[ins->a].ptr, ssz, false); }
                    vm_load_scalar(regs[ins->a].ptr, VM_TY, &regs[ins->dst]);
                    VM_NEXT();
                }
                VM_CASE(BC_ATOMIC_STORE) {
                    size_t ssz = vm_scalar_size(VM_TY);
                    if (ssz == 0u) { goto mem_trap; }
                    if (regs[ins->a].ptr == NULL && trap_null) { goto null_trap; }
                    if (regs[ins->a].ptr != NULL) { VM_CHECK_MEM(regs[ins->a].ptr, ssz, true); }
                    vm_store_scalar(regs[ins->a].ptr, VM_TY, &regs[ins->b]);
                    VM_NEXT();
                }
                VM_CASE(BC_ATOMIC_RMW) {
                    size_t ssz = vm_scalar_size(VM_TY);
                    if (ssz == 0u) { goto mem_trap; }
                    if (regs[ins->a].ptr == NULL && trap_null) { goto null_trap; }
                    if (regs[ins->a].ptr != NULL) { VM_CHECK_MEM(regs[ins->a].ptr, ssz, true); }
                    ZeusVmReg oldv;
                    vm_load_scalar(regs[ins->a].ptr, VM_TY, &oldv);
                    ZeusVmReg newv = oldv;
                    uint64_t rhs = regs[ins->b].u64[0];
                    switch ((ZeusIrAtomicRmwOp)ins->cmp) {
                        case IR_RMW_XCHG: newv.u64[0] = mask_u64(VM_TY, rhs); break;
                        case IR_RMW_ADD:  newv.u64[0] = mask_u64(VM_TY, oldv.u64[0] + rhs); break;
                        case IR_RMW_SUB:  newv.u64[0] = mask_u64(VM_TY, oldv.u64[0] - rhs); break;
                        case IR_RMW_AND:  newv.u64[0] = mask_u64(VM_TY, oldv.u64[0] & rhs); break;
                        case IR_RMW_OR:   newv.u64[0] = mask_u64(VM_TY, oldv.u64[0] | rhs); break;
                        case IR_RMW_XOR:  newv.u64[0] = mask_u64(VM_TY, oldv.u64[0] ^ rhs); break;
                        default: break;
                    }
                    vm_store_scalar(regs[ins->a].ptr, VM_TY, &newv);
                    regs[ins->dst] = oldv;
                    VM_NEXT();
                }
                VM_CASE(BC_CAS) {
                    size_t ssz = vm_scalar_size(VM_TY);
                    if (ssz == 0u) { goto mem_trap; }
                    if (regs[ins->a].ptr == NULL && trap_null) { goto null_trap; }
                    if (regs[ins->a].ptr != NULL) { VM_CHECK_MEM(regs[ins->a].ptr, ssz, true); }
                    uint32_t exp_r = fn->aux_u32[ins->b];
                    uint32_t des_r = fn->aux_u32[ins->b + 1u];
                    ZeusVmReg cur_v;
                    vm_load_scalar(regs[ins->a].ptr, VM_TY, &cur_v);
                    if (mask_u64(VM_TY, cur_v.u64[0]) == mask_u64(VM_TY, regs[exp_r].u64[0])) {
                        vm_store_scalar(regs[ins->a].ptr, VM_TY, &regs[des_r]);
                    }
                    regs[ins->dst] = cur_v;
                    VM_NEXT();
                }
                VM_CASE(BC_ATOMIC_LOAD16)
                    if (regs[ins->a].ptr == NULL || regs[ins->b].ptr == NULL) {
                        if (trap_null) { goto null_trap; }
                        VM_NEXT();
                    }
                    VM_CHECK_MEM(regs[ins->a].ptr, 16u, true);
                    VM_CHECK_MEM(regs[ins->b].ptr, 16u, false);
                    memcpy(regs[ins->a].ptr, regs[ins->b].ptr, 16u);
                    VM_NEXT();
                VM_CASE(BC_ATOMIC_STORE16)
                    if (regs[ins->a].ptr == NULL || regs[ins->b].ptr == NULL) {
                        if (trap_null) { goto null_trap; }
                        VM_NEXT();
                    }
                    VM_CHECK_MEM(regs[ins->a].ptr, 16u, true);
                    VM_CHECK_MEM(regs[ins->b].ptr, 16u, false);
                    memcpy(regs[ins->a].ptr, regs[ins->b].ptr, 16u);
                    VM_NEXT();
                VM_CASE(BC_ATOMIC_CAS16) {
                    uint32_t exp_r = fn->aux_u32[ins->b];
                    uint32_t des_r = fn->aux_u32[ins->b + 1u];
                    if (regs[ins->a].ptr == NULL || regs[exp_r].ptr == NULL || regs[des_r].ptr == NULL) {
                        if (trap_null) { goto null_trap; }
                        VM_NEXT();
                    }
                    VM_CHECK_MEM(regs[ins->a].ptr, 16u, true);
                    VM_CHECK_MEM(regs[exp_r].ptr, 16u, true);
                    VM_CHECK_MEM(regs[des_r].ptr, 16u, false);
                    if (memcmp(regs[ins->a].ptr, regs[exp_r].ptr, 16u) == 0) {
                        memcpy(regs[ins->a].ptr, regs[des_r].ptr, 16u);
                        regs[ins->dst].u64[0] = 1u;
                    } else {
                        memcpy(regs[exp_r].ptr, regs[ins->a].ptr, 16u);
                        regs[ins->dst].u64[0] = 0u;
                    }
                    VM_NEXT();
                }
                VM_CASE(BC_FENCE)
                    VM_NEXT();

                VM_CASE(BC_VLOAD) {
                    if (regs[ins->a].ptr == NULL) {
                        if (trap_null) { goto null_trap; }
                        memset(&regs[ins->dst], 0, sizeof(ZeusVmReg));
                        VM_NEXT();
                    }
                    uintptr_t base_u = (uintptr_t)regs[ins->a].ptr;
                    int64_t off_s = (int64_t)fn->const_u64[ins->b];
                    uintptr_t eff_u = (uintptr_t)((uint64_t)base_u + (uint64_t)off_s);
                    if ((off_s < 0 && eff_u > base_u) || (off_s > 0 && eff_u < base_u) || eff_u == 0u) {
                        if (trap_null) { goto mem_trap; }
                        memset(&regs[ins->dst], 0, sizeof(ZeusVmReg));
                        VM_NEXT();
                    }
                    const uint8_t *p = (const uint8_t *)eff_u;
                    VM_CHECK_MEM(p, 16u, false);
                    memcpy(regs[ins->dst].u8, p, 16u);
                    VM_NEXT();
                }
                VM_CASE(BC_VSTORE) {
                    if (regs[ins->a].ptr == NULL) {
                        if (trap_null) { goto null_trap; }
                        VM_NEXT();
                    }
                    uintptr_t base_u = (uintptr_t)regs[ins->a].ptr;
                    int64_t off_s = (int64_t)fn->const_u64[ins->b];
                    uintptr_t eff_u = (uintptr_t)((uint64_t)base_u + (uint64_t)off_s);
                    if ((off_s < 0 && eff_u > base_u) || (off_s > 0 && eff_u < base_u) || eff_u == 0u) {
                        if (trap_null) { goto mem_trap; }
                        VM_NEXT();
                    }
                    uint8_t *p = (uint8_t *)eff_u;
                    VM_CHECK_MEM(p, 16u, true);
                    memcpy(p, regs[ins->dst].u8, 16u);
                    VM_NEXT();
                }
                VM_CASE(BC_VSELECT) {
                    const ZeusVmReg *m = &regs[ins->a];
                    const ZeusVmReg *t = &regs[fn->aux_u32[ins->b]];
                    const ZeusVmReg *f = &regs[fn->aux_u32[ins->b + 1u]];
                    regs[ins->dst].u64[0] = (m->u64[0] & t->u64[0]) | (~m->u64[0] & f->u64[0]);
                    regs[ins->dst].u64[1] = (m->u64[1] & t->u64[1]) | (~m->u64[1] & f->u64[1]);
                    VM_NEXT();
                }
                VM_CASE(BC_VSPLAT)
                VM_CASE(BC_VADD)
                VM_CASE(BC_VSUB)
                VM_CASE(BC_VMUL)
                VM_CASE(BC_VFDIV)
                VM_CASE(BC_VAND)
                VM_CASE(BC_VOR)
                VM_CASE(BC_VXOR)
                VM_CASE(BC_VSMIN)
                VM_CASE(BC_VSMAX)
                VM_CASE(BC_VUMIN)
                VM_CASE(BC_VUMAX)
                VM_CASE(BC_VCMP)
                VM_CASE(BC_VMOVMASK)
                VM_CASE(BC_VPACK)
                VM_CASE(BC_VSADDLP)
                VM_CASE(BC_VSMUL_SUM)
                VM_CASE(BC_VREDUCE_ADD)
                VM_CASE(BC_VREDUCE_AND)
                VM_CASE(BC_VREDUCE_OR)
                VM_CASE(BC_VREDUCE_XOR)
                VM_CASE(BC_VREDUCE_SMIN)
                VM_CASE(BC_VREDUCE_SMAX)
                VM_CASE(BC_VREDUCE_UMIN)
                VM_CASE(BC_VREDUCE_UMAX)
                VM_CASE(BC_VBITCAST)
                VM_CASE(BC_VSHUFFLE)
                VM_CASE(BC_VEXT)
                VM_CASE(BC_VSHIFT)
                VM_CASE(BC_CRC32)
                    vm_exec_simd(VM_CUR_BC_INST(), regs);
                    VM_NEXT();

                VM_CASE(BC_CALL) {
                    VM_CHARGE_STEPS();
                    fr->pc = VM_CUR_PC();
                    const ZeusBcCallSite *cs = &fn->calls[ins->a];

                    /* Fast path: direct non-variadic interpreted call (zero intermediate copy) */
                    if (cs->direct_fn_idx >= 0 && !cs->is_variadic &&
                        !im->funcs[cs->direct_fn_idx].is_variadic) {
                        if (depth >= max_depth) {
                            if (im->diags != NULL) {
                                ZeusSourceLoc loc = {fn->name, 0u, 0u, 0u, 0u};
                                zeus_diag_emitf(im->diags, ZEUS_DIAG_ERROR, loc,
                                               "interpreter call depth limit (%u) exceeded", lim_depth);
                            }
                            status = ZEUS_ERR_LIMIT;
                            goto done;
                        }
                        const ZeusInterpFunc *callee = &im->funcs[cs->direct_fn_idx];
                        size_t saved_va = im->va_top;
                        uint32_t saved_va_spans = im->va_span_count;
                        size_t saved_reg = im->reg_top;
                        size_t saved_stk = im->stack_top;
                        size_t arg_reg_base = im->reg_top;
                        size_t cal_al = callee->frame_align > 0u ? (size_t)callee->frame_align : 16u;
                        size_t cal_sb = vm_align_stack_off(im->stack_mem, im->stack_top, cal_al);
                        if (im->reg_top > eff_reg_cap ||
                            (uint64_t)cs->arg_count + (uint64_t)callee->reg_count >
                                (uint64_t)(eff_reg_cap - im->reg_top) ||
                            cal_sb < im->stack_top || cal_sb > eff_stack_cap ||
                            (uint64_t)callee->frame_size > (uint64_t)(eff_stack_cap - cal_sb)) {
                            status = ZEUS_ERR_LIMIT;
                            goto done;
                        }
                        ZeusVmReg *dst_args = im->reg_mem + arg_reg_base;
                        const uint32_t *c_arg_idx = fn->call_args + cs->arg_start;
                        for (uint32_t ai = 0u; ai < cs->arg_count; ai++) {
                            dst_args[ai] = regs[c_arg_idx[ai]];
                        }
                        im->reg_top += cs->arg_count;

                        VmFrame *nf = &frames[depth++];
                        nf->func_idx = (uint32_t)cs->direct_fn_idx;
                        nf->frame_id = ++im->next_frame_id;
                        nf->pc = 0u;
                        nf->call_dst_reg = (VM_TY != IR_VOID) ? ins->dst : ZEUS_IR_NONE;
                        nf->reg_base = im->reg_top;
                        nf->stack_base = cal_sb;
                        nf->saved_stack_top = saved_stk;
                        nf->saved_reg_top = saved_reg;
                        nf->saved_va_top = saved_va;
                        nf->saved_va_span_count = saved_va_spans;
                        nf->ret_agg_ptr = (cs->ret_ptr_reg != ZEUS_IR_NONE)
                                              ? regs[cs->ret_ptr_reg].ptr
                                              : NULL;
                        nf->incoming_args = cs->arg_count > 0u ? dst_args : NULL;
                        nf->incoming_argc = cs->arg_count;
                        nf->va_ptr = NULL;
                        nf->va_end = NULL;

                        im->reg_top += callee->reg_count;
                        im->stack_top = cal_sb + callee->frame_size;
                        if (trace_on) {
                            im->trace_cb(im->owner_vm_inst, ZEUS_VM_TRACE_ENTER, nf->func_idx,
                                         callee->name, entry_frame_top + depth, steps, im->trace_ud);
                        }
                        goto switch_frame;
                    }

                    ZeusVmReg cargs_stack[16];
                    ZeusVmReg *cargs = cs->arg_count <= 16u
                                          ? cargs_stack
                                          : (ZeusVmReg *)calloc(cs->arg_count, sizeof(ZeusVmReg));
                    if (cs->arg_count > 16u && cargs == NULL) {
                        status = ZEUS_ERR_OUT_OF_MEMORY;
                        goto done;
                    }
                    for (uint32_t ai = 0u; ai < cs->arg_count; ai++) {
                        cargs[ai] = regs[fn->call_args[cs->arg_start + ai]];
                    }
                    void *cret_ptr = (cs->ret_ptr_reg != ZEUS_IR_NONE)
                                         ? regs[cs->ret_ptr_reg].ptr
                                         : NULL;

                    /* Resolve callee: interpreted function vs host FFI vs VM setjmp/longjmp */
                    int32_t target_fi = cs->direct_fn_idx;
                    const char *host_sym = cs->sym_name;
                    if (target_fi < 0 && cs->indirect_reg != ZEUS_IR_NONE) {
                        void *fnp = regs[cs->indirect_reg].ptr;
                        int32_t tfi = zeus_interp_func_from_tag(im, fnp);
                        if (tfi >= 0) {
                            if (im->funcs[tfi].is_defined) {
                                target_fi = tfi;
                            } else {
                                host_sym = im->funcs[tfi].name;
                            }
                        } else if (fnp == NULL) {
                            if (cargs != cargs_stack) { free(cargs); }
                            if (im->diags != NULL) {
                                ZeusSourceLoc loc = {fn->name, 0u, 0u, 0u, 0u};
                                zeus_diag_emit(im->diags, ZEUS_DIAG_ERROR, loc,
                                              "interpreter trap: null function pointer call");
                            }
                            status = ZEUS_ERR_TRAP;
                            goto done;
                        }
                    }

                    /* VM-native setjmp / longjmp (100% pure ISO C11, VM-private state table!) */
                    if (target_fi < 0 && host_sym != NULL) {
                        bool is_setjmp = (strcmp(host_sym, "setjmp") == 0 ||
                                          strcmp(host_sym, "_setjmp") == 0 ||
                                          strcmp(host_sym, "_setjmpex") == 0 ||
                                          strcmp(host_sym, "sigsetjmp") == 0);
                        bool is_longjmp = (strcmp(host_sym, "longjmp") == 0 ||
                                           strcmp(host_sym, "_longjmp") == 0 ||
                                           strcmp(host_sym, "siglongjmp") == 0);
                        if (is_setjmp || is_longjmp) {
                            if ((im->sandbox_flags & ZEUS_SANDBOX_NO_DEFAULT_LIBC) != 0u) {
                                if (cargs != cargs_stack) { free(cargs); }
                                if (im->diags != NULL) {
                                    ZeusSourceLoc loc = {fn->name, 0u, 0u, 0u, 0u};
                                    zeus_diag_emitf(im->diags, ZEUS_DIAG_ERROR, loc,
                                                   "interpreter sandbox: '%s' blocked", host_sym);
                                }
                                status = ZEUS_ERR_TRAP;
                                goto done;
                            }
                            if (is_setjmp) {
                                if (cs->arg_count < 1u || cargs[0].ptr == NULL) {
                                    if (cargs != cargs_stack) { free(cargs); }
                                    goto null_trap;
                                }
                                if (check_mem && !zeus_interp_module_ptr_valid(im, cargs[0].ptr, sizeof(VmJmpCookie), true)) {
                                    if (cargs != cargs_stack) { free(cargs); }
                                    goto mem_trap;
                                }
                                if (im->next_jmp_handle == UINT64_MAX) {
                                    if (cargs != cargs_stack) { free(cargs); }
                                    status = ZEUS_ERR_LIMIT;
                                    goto done;
                                }
                                ZeusInterpJmpEntry je;
                                je.handle = ++im->next_jmp_handle;
                                je.coro = coro;
                                je.frame_idx = depth - 1u;
                                je.frame_id = fr->frame_id;
                                je.func_idx = fr->func_idx;
                                je.resume_pc = fr->pc;
                                je.dst_reg = (VM_TY != IR_VOID) ? ins->dst : ZEUS_IR_NONE;
                                je.stack_top = im->stack_top;
                                je.reg_top = im->reg_top;
                                je.va_top = im->va_top;
                                je.va_span_count = im->va_span_count;
                                if (!vm_jmp_register(im, &je)) {
                                    if (cargs != cargs_stack) { free(cargs); }
                                    status = ZEUS_ERR_LIMIT;
                                    goto done;
                                }
                                VmJmpCookie ck;
                                ck.magic = ZEUS_INTERP_JMP_MAGIC;
                                ck.handle = je.handle;
                                memcpy(cargs[0].ptr, &ck, sizeof(ck));
                                if (VM_TY != IR_VOID) {
                                    regs[ins->dst].u64[0] = 0u;
                                }
                                if (cargs != cargs_stack) { free(cargs); }
                                VM_NEXT();
                            }
                            /* longjmp */
                            if (cs->arg_count < 1u || cargs[0].ptr == NULL) {
                                if (cargs != cargs_stack) { free(cargs); }
                                status = ZEUS_ERR_TRAP;
                                goto done;
                            }
                            if (check_mem && !zeus_interp_module_ptr_valid(im, cargs[0].ptr, sizeof(VmJmpCookie), false)) {
                                if (cargs != cargs_stack) { free(cargs); }
                                goto mem_trap;
                            }
                            VmJmpCookie ck;
                            memcpy(&ck, cargs[0].ptr, sizeof(ck));
                            int32_t jval = (cs->arg_count >= 2u) ? (int32_t)cargs[1].i64[0] : 1;
                            if (jval == 0) { jval = 1; }
                            if (cargs != cargs_stack) { free(cargs); }
                            const ZeusInterpJmpEntry *je = (ck.magic == ZEUS_INTERP_JMP_MAGIC)
                                                              ? vm_jmp_lookup(im, ck.handle)
                                                              : NULL;
                            if (je == NULL || je->coro != coro || je->frame_idx >= depth) {
                                status = ZEUS_ERR_TRAP;
                                goto done;
                            }
                            VmFrame *target_fr = &frames[je->frame_idx];
                            if (target_fr->frame_id != je->frame_id ||
                                target_fr->func_idx != je->func_idx ||
                                je->func_idx >= im->func_count ||
                                je->resume_pc >= im->funcs[je->func_idx].code_count ||
                                je->stack_top > im->stack_cap ||
                                je->reg_top > im->reg_cap ||
                                je->va_top > im->va_cap ||
                                je->va_span_count > im->va_span_count ||
                                (je->dst_reg != ZEUS_IR_NONE &&
                                 (je->dst_reg >= im->funcs[je->func_idx].reg_count ||
                                  target_fr->reg_base + je->dst_reg >= im->reg_cap))) {
                                status = ZEUS_ERR_TRAP;
                                goto done;
                            }
                            for (uint32_t fi_p = depth; fi_p > je->frame_idx + 1u; fi_p--) {
                                vm_jmp_prune_frame(im, coro, frames[fi_p - 1u].frame_id);
                            }
                            depth = je->frame_idx + 1u;
                            im->stack_top = je->stack_top;
                            im->reg_top = je->reg_top;
                            im->va_top = je->va_top;
                            im->va_span_count = je->va_span_count;
                            target_fr->pc = je->resume_pc;
                            if (je->dst_reg != ZEUS_IR_NONE) {
                                im->reg_mem[target_fr->reg_base + je->dst_reg].i64[0] = (int64_t)jval;
                            }
                            goto switch_frame;
                        }
                    }

                    if (target_fi >= 0) {
                        /* Push interpreted call frame */
                        if (depth >= max_depth) {
                            if (cargs != cargs_stack) { free(cargs); }
                            if (im->diags != NULL) {
                                ZeusSourceLoc loc = {fn->name, 0u, 0u, 0u, 0u};
                                zeus_diag_emitf(im->diags, ZEUS_DIAG_ERROR, loc,
                                               "interpreter call depth limit (%u) exceeded", lim_depth);
                            }
                            status = ZEUS_ERR_LIMIT;
                            goto done;
                        }
                        const ZeusInterpFunc *callee = &im->funcs[target_fi];
                        size_t saved_va = im->va_top;
                        uint32_t saved_va_spans = im->va_span_count;
                        size_t saved_reg = im->reg_top;
                        size_t saved_stk = im->stack_top;

                        /* Pack incoming args into reg_mem scratch (persists across callee lifetime) */
                        size_t arg_reg_base = im->reg_top;
                        size_t cal_al = callee->frame_align > 0u ? (size_t)callee->frame_align : 16u;
                        size_t cal_sb = vm_align_stack_off(im->stack_mem, im->stack_top, cal_al);
                        if (im->reg_top > eff_reg_cap ||
                            (uint64_t)cs->arg_count + (uint64_t)callee->reg_count >
                                (uint64_t)(eff_reg_cap - im->reg_top) ||
                            cal_sb < im->stack_top || cal_sb > eff_stack_cap ||
                            (uint64_t)callee->frame_size > (uint64_t)(eff_stack_cap - cal_sb)) {
                            if (cargs != cargs_stack) { free(cargs); }
                            status = ZEUS_ERR_LIMIT;
                            goto done;
                        }
                        if (cs->arg_count > 0u) {
                            memcpy(im->reg_mem + arg_reg_base, cargs,
                                   (size_t)cs->arg_count * sizeof(ZeusVmReg));
                            im->reg_top += cs->arg_count;
                        }

                        /* Pack variadic args into va_mem if callee is variadic */
                        const uint8_t *callee_va = NULL;
                        const uint8_t *callee_va_end = NULL;
                        if (callee->is_variadic || cs->is_variadic) {
                            if (!vm_ensure_va_buf(im)) {
                                if (cargs != cargs_stack) { free(cargs); }
                                im->reg_top = saved_reg;
                                im->va_top = saved_va;
                                im->va_span_count = saved_va_spans;
                                status = ZEUS_ERR_OUT_OF_MEMORY;
                                goto done;
                            }
                            uint32_t fixed = callee->is_variadic ? callee->param_count : cs->fixed_arg_count;
                            size_t va_start = (im->va_top + 15u) & ~(size_t)15u;
                            size_t va_cur = va_start;
                            for (uint32_t ai = fixed; ai < cs->arg_count; ai++) {
                                bool is_agg = (cs->arg_abis != NULL &&
                                               cs->arg_abis[ai].kind != ABI_SCALAR);
                                bool is_indir_ptr = is_agg &&
                                                    cs->arg_abis[ai].kind == ABI_STRUCT_INDIRECT &&
                                                    im->target->abi != ZEUS_ABI_X86_64_SYSV;
                                if (is_agg && !is_indir_ptr) {
                                    uint32_t asz = cs->arg_abis[ai].size;
                                    uint32_t aal = cs->arg_abis[ai].align;
                                    if (aal >= 16u) { va_cur = (va_cur + 15u) & ~(size_t)15u; }
                                    size_t step = 0u;
                                    if (!zeus_align_up_size((size_t)asz, 8u, &step)) {
                                        if (cargs != cargs_stack) { free(cargs); }
                                        im->reg_top = saved_reg;
                                        im->va_top = saved_va;
                                        im->va_span_count = saved_va_spans;
                                        status = ZEUS_ERR_LIMIT;
                                        goto done;
                                    }
                                    if (step == 0u) { step = 8u; }
                                    if (va_cur > im->va_cap || step > im->va_cap - va_cur) {
                                        if (cargs != cargs_stack) { free(cargs); }
                                        im->reg_top = saved_reg;
                                        im->va_top = saved_va;
                                        im->va_span_count = saved_va_spans;
                                        status = ZEUS_ERR_LIMIT;
                                        goto done;
                                    }
                                    memset(im->va_mem + va_cur, 0, step);
                                    if (cargs[ai].ptr != NULL && asz > 0u) {
                                        if (check_mem && !zeus_interp_module_ptr_valid(im, cargs[ai].ptr, asz, false)) {
                                            if (cargs != cargs_stack) { free(cargs); }
                                            im->reg_top = saved_reg;
                                            im->va_top = saved_va;
                                            im->va_span_count = saved_va_spans;
                                            goto mem_trap;
                                        }
                                        memcpy(im->va_mem + va_cur, cargs[ai].ptr, asz);
                                    }
                                    va_cur += step;
                                } else {
                                    if (va_cur + 8u > im->va_cap) {
                                        if (cargs != cargs_stack) { free(cargs); }
                                        im->reg_top = saved_reg;
                                        im->va_top = saved_va;
                                        im->va_span_count = saved_va_spans;
                                        status = ZEUS_ERR_LIMIT;
                                        goto done;
                                    }
                                    memcpy(im->va_mem + va_cur, &cargs[ai].u64[0], 8u);
                                    va_cur += 8u;
                                }
                            }
                            im->va_top = va_cur;
                            callee_va = im->va_mem + va_start;
                            callee_va_end = im->va_mem + va_cur;
                            if (!vm_va_span_push(im, callee_va, callee_va_end)) {
                                if (cargs != cargs_stack) { free(cargs); }
                                im->reg_top = saved_reg;
                                im->va_top = saved_va;
                                im->va_span_count = saved_va_spans;
                                status = ZEUS_ERR_OUT_OF_MEMORY;
                                goto done;
                            }
                        }
                        if (cargs != cargs_stack) { free(cargs); }

                        VmFrame *nf = &frames[depth++];
                        nf->func_idx = (uint32_t)target_fi;
                        nf->frame_id = ++im->next_frame_id;
                        nf->pc = 0u;
                        nf->call_dst_reg = (VM_TY != IR_VOID) ? ins->dst : ZEUS_IR_NONE;
                        nf->reg_base = im->reg_top;
                        nf->stack_base = cal_sb;
                        nf->saved_stack_top = saved_stk;
                        nf->saved_reg_top = saved_reg;
                        nf->saved_va_top = saved_va;
                        nf->saved_va_span_count = saved_va_spans;
                        nf->ret_agg_ptr = cret_ptr;
                        nf->incoming_args = cs->arg_count > 0u ? (im->reg_mem + arg_reg_base) : NULL;
                        nf->incoming_argc = cs->arg_count;
                        nf->va_ptr = callee_va;
                        nf->va_end = callee_va_end;

                        im->reg_top += callee->reg_count;
                        im->stack_top = cal_sb + callee->frame_size;
                        if (trace_on) {
                            im->trace_cb(im->owner_vm_inst, ZEUS_VM_TRACE_ENTER, nf->func_idx,
                                         callee->name, entry_frame_top + depth, steps, im->trace_ud);
                        }
                        goto switch_frame;
                    }

                    /* Host FFI call (sync steps & frame_top before re-entrant callbacks) */
                    im->steps_executed = steps;
                    im->frame_top = entry_frame_top + depth;
                    ZeusVmReg host_ret;
                    ZeusStatus hst = zeus_interp_ffi_call(im, host_sym, cs, cargs, cret_ptr, &host_ret);
                    im->frame_top = entry_frame_top;
                    steps = im->steps_executed;
                    if (cargs != cargs_stack) { free(cargs); }
                    if (coro != NULL && coro->pending_free) {
                        status = ZEUS_ERR_TRAP;
                        goto done;
                    }
                    if (coro != NULL && (hst == ZEUS_ERR_YIELDED || coro->yield_requested)) {
                        coro->yield_requested = false;
                        coro->yield_dst_reg = (VM_TY != IR_VOID) ? ins->dst : ZEUS_IR_NONE;
                        coro->yield_ret_type = VM_TY;
                        coro->frame_top = depth;
                        coro->step_paused = false;
                        status = ZEUS_ERR_YIELDED;
                        goto done_suspend;
                    }
                    if (hst != ZEUS_OK) {
                        status = hst;
                        goto done;
                    }
                    if (VM_TY != IR_VOID) {
                        regs[ins->dst] = host_ret;
                    }
                    VM_NEXT();
                }

                VM_CASE(BC_JMP)
                    VM_CHARGE_STEPS();
                    VM_JUMP(ins->a);
                    VM_NEXT();

                VM_CASE(BC_BR)
                    VM_CHARGE_STEPS();
                    VM_JUMP((mask_u64(VM_TY, regs[ins->dst].u64[0]) != 0u) ? ins->a : ins->b);
                    VM_NEXT();

                VM_CASE(BC_SWITCH) {
                    VM_CHARGE_STEPS();
                    const ZeusBcSwitchTable *st = &fn->switches[ins->a];
                    uint64_t val = mask_u64(VM_TY, regs[ins->dst].u64[0]);
                    uint64_t min_v = mask_u64(VM_TY, st->min_val);
                    uint64_t diff = mask_u64(VM_TY, val - min_v);
                    if (diff < (uint64_t)st->count) {
                        VM_JUMP(st->target_pcs[diff]);
                    } else {
                        VM_JUMP(st->default_pc);
                    }
                    VM_NEXT();
                }

                VM_CASE(BC_INDIRECT_BR) {
                    VM_CHARGE_STEPS();
                    void *p = regs[ins->dst].ptr;
                    if (p == NULL || im->bb_tags == NULL) {
                        status = ZEUS_ERR_TRAP;
                        goto done;
                    }
                    uintptr_t up = (uintptr_t)p;
                    uintptr_t base = (uintptr_t)(im->bb_tags + fn->bb_tag_base);
                    uintptr_t end = base + (uintptr_t)fn->bb_count;
                    if (up < base || up >= end) {
                        status = ZEUS_ERR_TRAP;
                        goto done;
                    }
                    VM_JUMP(fn->bb_pcs[up - base]);
                    VM_NEXT();
                }

                VM_CASE(BC_RET) {
                    VM_CHARGE_STEPS();
                    if (trace_on) {
                        im->trace_cb(im->owner_vm_inst, ZEUS_VM_TRACE_EXIT, fr->func_idx,
                                     fn->name, entry_frame_top + depth, steps, im->trace_ud);
                    }
                    ZeusVmReg rv;
                    if (ins->dst != 0u) {
                        rv = regs[ins->a];
                        if (ins->flags != 0u && fr->ret_agg_ptr != NULL && rv.ptr != NULL &&
                            fn->ret_abi.size > 0u) {
                            VM_CHECK_MEM(fr->ret_agg_ptr, fn->ret_abi.size, true);
                            VM_CHECK_MEM(rv.ptr, fn->ret_abi.size, false);
                            memcpy(fr->ret_agg_ptr, rv.ptr, fn->ret_abi.size);
                        }
                    } else {
                        rv.u64[0] = 0u;
                        rv.u64[1] = 0u;
                    }
                    vm_jmp_prune_frame(im, coro, fr->frame_id);
                    im->stack_top = fr->saved_stack_top;
                    im->reg_top = fr->saved_reg_top;
                    im->va_top = fr->saved_va_top;
                    im->va_span_count = fr->saved_va_span_count;
                    if (depth == 1u) {
                        final_ret = rv;
                        goto done;
                    }
                    uint32_t caller_dst = fr->call_dst_reg;
                    depth--;
                    VmFrame *pf = &frames[depth - 1u];
                    if (fn->ret_type != IR_VOID && fn->ret_abi.kind == ABI_SCALAR &&
                        caller_dst != ZEUS_IR_NONE &&
                        caller_dst < im->funcs[pf->func_idx].reg_count &&
                        pf->reg_base + caller_dst < im->reg_cap) {
                        im->reg_mem[pf->reg_base + caller_dst] = rv;
                    }
                    goto switch_frame;
                }

                VM_CASE(BC_TRAP) {
                    VM_CHARGE_STEPS();
                    const ZeusBcTrapInfo *ti =
                        (ins->cmp == 1u && fn->trap_infos != NULL && ins->a < fn->trap_info_count)
                            ? &fn->trap_infos[ins->a]
                            : NULL;
                    if (im->diags != NULL) {
                        if (ti != NULL) {
                            const char *tf = (ti->filename != NULL && ti->filename[0] != '\0')
                                                 ? ti->filename
                                                 : (fn->src_file != NULL && fn->src_file[0] != '\0'
                                                        ? fn->src_file
                                                        : fn->name);
                            const char *tr = (ti->reason != NULL && ti->reason[0] != '\0')
                                                 ? ti->reason
                                                 : "runtime check failed";
                            ZeusSourceLoc loc = {tf, ti->line, ti->col, 0u, 0u};
                            zeus_diag_emitf(im->diags, ZEUS_DIAG_ERROR, loc,
                                            "Safe C runtime trap: %s", tr);
                        } else if (im->last_ubsan_msg[0] != '\0') {
                            ZeusSourceLoc loc = {fn->src_file != NULL ? fn->src_file : fn->name,
                                                 0u, 0u, 0u, 0u};
                            zeus_diag_emit(im->diags, ZEUS_DIAG_ERROR, loc, im->last_ubsan_msg);
                        } else {
                            ZeusSourceLoc loc = {fn->src_file != NULL ? fn->src_file : fn->name,
                                                 0u, 0u, 0u, 0u};
                            zeus_diag_emit(im->diags, ZEUS_DIAG_ERROR, loc,
                                          "interpreter trap: runtime check failed (IR_TRAP)");
                        }
                    }
                    if (dbg_on) {
                        fr->pc = VM_CUR_PC() - 1u;
                        const char *tmsg = im->last_ubsan_msg[0] != '\0'
                                               ? im->last_ubsan_msg
                                               : (ti != NULL && ti->reason != NULL &&
                                                  ti->reason[0] != '\0'
                                                      ? ti->reason
                                                      : "runtime trap (Safe C / UBSan check failed)");
                        (void)vm_fire_debug_hook(im, ZEUS_DBG_EV_TRAP, tmsg, frames, depth);
                        im->last_ubsan_msg[0] = '\0';
                    }
                    status = ZEUS_ERR_TRAP;
                    goto done;
                }

                VM_CASE(BC_UNREACHABLE)
                    VM_CHARGE_STEPS();
                    if (im->diags != NULL) {
                        ZeusSourceLoc loc = {fn->name, 0u, 0u, 0u, 0u};
                        zeus_diag_emit(im->diags, ZEUS_DIAG_ERROR, loc,
                                      "interpreter trap: reached unreachable code");
                    }
                    if (dbg_on) {
                        fr->pc = VM_CUR_PC() - 1u;
                        (void)vm_fire_debug_hook(im, ZEUS_DBG_EV_TRAP, "reached unreachable code", frames, depth);
                    }
                    status = ZEUS_ERR_TRAP;
                    goto done;

                VM_CASE(BC_DEBUG_LINE)
                    if (dbg_on) {
                        uint32_t ln = ins->a;
                        if (ln != 0u && (ln != dbg_last_line || depth != dbg_last_depth)) {
                            dbg_last_line = ln;
                            dbg_last_depth = depth;
                            fr->pc = VM_CUR_PC() - 1u;
                            if (vm_fire_debug_hook(im, ZEUS_DBG_EV_LINE, NULL, frames, depth) == ZEUS_DBG_ACT_TERMINATE) {
                                status = ZEUS_ERR_LIMIT;
                                goto done;
                            }
                        }
                    }
                    VM_NEXT();

                VM_DEFAULT()
                    status = ZEUS_ERR_UNSUPPORTED;
                    goto done;
#if VM_USE_THREADED
#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
#else
            }
        }
#endif
#undef VM_CASE
#undef VM_DEFAULT
#undef VM_NEXT
#undef VM_JUMP
#undef VM_CUR_PC
#undef VM_CUR_BC_INST
#undef VM_JUMP_TGT
#undef VM_TY
#undef VM_STEPS_DELTA
#undef VM_RESET_BLK
#undef VM_USE_THREADED
    switch_frame:
        ;
    }

#undef VM_CHARGE_STEPS
#undef VM_CHECK_MEM

    goto done;

mem_trap:
    trap_reason = "invalid memory access";
    if (im->diags != NULL) {
        const char *trap_fn = (depth > 0u) ? im->funcs[frames[depth - 1u].func_idx].name : NULL;
        ZeusSourceLoc loc = {trap_fn, 0u, 0u, 0u, 0u};
        zeus_diag_emit(im->diags, ZEUS_DIAG_ERROR, loc,
                      "interpreter trap: out-of-bounds or revoked memory access");
    }
    if (dbg_on && depth > 0u) {
        (void)vm_fire_debug_hook(im, ZEUS_DBG_EV_TRAP, trap_reason, frames, depth);
    }
    status = ZEUS_ERR_TRAP;
    goto done;

null_trap:
    trap_reason = "null pointer dereference";
    if (im->diags != NULL) {
        const char *trap_fn = (depth > 0u) ? im->funcs[frames[depth - 1u].func_idx].name : NULL;
        ZeusSourceLoc loc = {trap_fn, 0u, 0u, 0u, 0u};
        zeus_diag_emit(im->diags, ZEUS_DIAG_ERROR, loc,
                      "interpreter trap: null pointer dereference");
    }
    if (dbg_on && depth > 0u) {
        (void)vm_fire_debug_hook(im, ZEUS_DBG_EV_TRAP, trap_reason, frames, depth);
    }
    status = ZEUS_ERR_TRAP;
    goto done;

done_suspend:
    im->steps_executed = steps;
    im->frame_top = depth;
    return status;

done:
    for (uint32_t fi_p = depth; fi_p > 0u; fi_p--) {
        if (status != ZEUS_OK && trace_on && entry_frame_top != UINT32_MAX) {
            uint32_t fidx = frames[fi_p - 1u].func_idx;
            im->trace_cb(im->owner_vm_inst, ZEUS_VM_TRACE_EXIT, fidx,
                         im->funcs[fidx].name, entry_frame_top + fi_p, steps, im->trace_ud);
        }
        vm_jmp_prune_frame(im, coro, frames[fi_p - 1u].frame_id);
    }
    im->steps_executed = steps;
    im->frame_top = entry_frame_top;
    im->stack_top = entry_stack_top;
    im->reg_top = entry_reg_top;
    im->va_top = entry_va_top;
    im->va_span_count = entry_va_span_count;
    if (status == ZEUS_OK && out_ret != NULL) {
        *out_ret = final_ret;
    }
    return status;
}

bool zeus_interp_prebuild_threaded(ZeusInterpModule *im) {
    if (im == NULL) { return false; }
#if defined(ZEUS_INTERP_THREADED) && (defined(__GNUC__) || defined(__clang__))
    if (im->func_count == 0u) { return true; }
    VmFrame dummy;
    memset(&dummy, 0, sizeof(dummy));
    void *saved_fm = im->frame_mem;
    im->frame_mem = &dummy;
    /* Pass entry_frame_top=UINT32_MAX with frames=&dummy; vm_exec_frames prebuilds and returns */
    ZeusStatus st = vm_exec_frames(im, UINT32_MAX, 1u, 1u, 1u, 0u, 0u, 0u, NULL, NULL);
    im->frame_mem = saved_fm;
    return st == ZEUS_OK;
#else
    return true;
#endif
}

ZeusStatus zeus_interp_exec_func_raw(ZeusInterpModule *im, uint32_t func_idx,
                                   const ZeusVmReg *args, uint32_t arg_count,
                                   void *ret_agg_ptr, const uint8_t *va_buf, size_t va_len,
                                   ZeusVmReg *out_ret) {
    if (im == NULL || func_idx >= im->func_count || !im->funcs[func_idx].is_defined) {
        return ZEUS_ERR_INVALID_ARG;
    }
    if (im->stack_mem == NULL || im->reg_mem == NULL || im->frame_mem == NULL) {
        if (!vm_ensure_buffers(im)) {
            return ZEUS_ERR_OUT_OF_MEMORY;
        }
    }

    uint32_t lim_depth = im->frame_cap;
    if (im->call_depth_limit > 0u && im->call_depth_limit < lim_depth) {
        lim_depth = im->call_depth_limit;
    }
    uint32_t entry_frame_top = im->frame_top;
    if (entry_frame_top >= lim_depth) {
        if (im->diags != NULL) {
            ZeusSourceLoc loc = {im->funcs[func_idx].name, 0u, 0u, 0u, 0u};
            zeus_diag_emitf(im->diags, ZEUS_DIAG_ERROR, loc,
                           "interpreter call depth limit (%u) exceeded", lim_depth);
        }
        return ZEUS_ERR_LIMIT;
    }
    VmFrame *frames = (VmFrame *)im->frame_mem + entry_frame_top;
    uint32_t max_depth = lim_depth - entry_frame_top;

    size_t entry_stack_top = im->stack_top;
    size_t entry_reg_top = im->reg_top;
    size_t entry_va_top = im->va_top;
    uint32_t entry_va_span_count = im->va_span_count;
    size_t eff_stack_cap = vm_eff_stack_cap(im);
    size_t eff_reg_cap = vm_eff_reg_cap(im);

    const ZeusInterpFunc *f0 = &im->funcs[func_idx];
    size_t f0_al = f0->frame_align > 0u ? (size_t)f0->frame_align : 16u;
    size_t f0_sb = vm_align_stack_off(im->stack_mem, im->stack_top, f0_al);
    if (im->reg_top > eff_reg_cap ||
        (uint64_t)f0->reg_count > (uint64_t)(eff_reg_cap - im->reg_top) ||
        f0_sb < im->stack_top || f0_sb > eff_stack_cap ||
        (uint64_t)f0->frame_size > (uint64_t)(eff_stack_cap - f0_sb)) {
        return ZEUS_ERR_LIMIT;
    }

    VmFrame *cur_f = &frames[0];
    cur_f->func_idx = func_idx;
    cur_f->frame_id = ++im->next_frame_id;
    cur_f->pc = 0u;
    cur_f->call_dst_reg = 0u;
    cur_f->reg_base = im->reg_top;
    cur_f->stack_base = f0_sb;
    cur_f->saved_stack_top = im->stack_top;
    cur_f->saved_reg_top = im->reg_top;
    cur_f->saved_va_top = im->va_top;
    cur_f->saved_va_span_count = entry_va_span_count;
    cur_f->ret_agg_ptr = ret_agg_ptr;
    cur_f->incoming_args = args;
    cur_f->incoming_argc = arg_count;
    cur_f->va_ptr = va_buf;
    cur_f->va_end = (va_buf != NULL) ? (va_buf + va_len) : NULL;
    if (va_buf != NULL && !vm_va_span_push(im, va_buf, va_buf + va_len)) {
        return ZEUS_ERR_OUT_OF_MEMORY;
    }

    im->reg_top += f0->reg_count;
    im->stack_top = f0_sb + f0->frame_size;

    ZeusInterpCoro *outer_coro = im->active_coro;
    if (outer_coro != NULL) { outer_coro->c_nesting++; }
    ZeusStatus st = vm_exec_frames(im, entry_frame_top, 1u, max_depth, lim_depth,
                                  entry_stack_top, entry_reg_top, entry_va_top,
                                  NULL, out_ret);
    im->va_span_count = entry_va_span_count;
    if (outer_coro != NULL) { outer_coro->c_nesting--; }
    return st;
}

ZeusStatus zeus_interp_exec_func(ZeusInterpModule *im, uint32_t func_idx,
                               const ZeusVal *args, size_t arg_count, ZeusVal *out_ret) {
    if (im == NULL || func_idx >= im->func_count || !im->funcs[func_idx].is_defined) {
        return ZEUS_ERR_INVALID_ARG;
    }
    if ((arg_count > 0u && args == NULL) || arg_count > (size_t)UINT32_MAX) {
        return ZEUS_ERR_INVALID_ARG;
    }
    const ZeusInterpFunc *fn = &im->funcs[func_idx];
    ZeusVmReg stack_args[16];
    ZeusVmReg *vargs = NULL;
    if (arg_count > 0u) {
        if (arg_count <= 4u) {
            vargs = stack_args;
            for (size_t i = 0u; i < arg_count; i++) {
                stack_args[i].u64[0] = 0u;
                stack_args[i].u64[1] = 0u;
                switch (args[i].kind) {
                    case ZEUS_VAL_I64:  stack_args[i].i64[0] = args[i].i64; break;
                    case ZEUS_VAL_U64:  stack_args[i].u64[0] = args[i].u64; break;
                    case ZEUS_VAL_F32:  stack_args[i].f32[0] = args[i].f32; break;
                    case ZEUS_VAL_F64:  stack_args[i].f64[0] = args[i].f64; break;
                    case ZEUS_VAL_PTR:  stack_args[i].ptr = args[i].ptr; break;
                    case ZEUS_VAL_VOID:
                    default:           break;
                }
            }
        } else {
            vargs = arg_count <= 16u ? stack_args : (ZeusVmReg *)calloc(arg_count, sizeof(ZeusVmReg));
            if (vargs == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
            for (size_t i = 0u; i < arg_count; i++) {
                vargs[i].u64[0] = 0u;
                vargs[i].u64[1] = 0u;
                switch (args[i].kind) {
                    case ZEUS_VAL_I64: vargs[i].i64[0] = args[i].i64; break;
                    case ZEUS_VAL_U64: vargs[i].u64[0] = args[i].u64; break;
                    case ZEUS_VAL_F32: vargs[i].f32[0] = args[i].f32; break;
                    case ZEUS_VAL_F64: vargs[i].f64[0] = args[i].f64; break;
                    case ZEUS_VAL_PTR: vargs[i].ptr = args[i].ptr; break;
                    case ZEUS_VAL_VOID:
                    default: break;
                }
            }
        }
    }

    ZeusVmReg rv;
    ZeusStatus st = zeus_interp_exec_func_raw(im, func_idx, vargs, (uint32_t)arg_count,
                                            NULL, NULL, 0u, &rv);
    if (vargs != NULL && vargs != stack_args) { free(vargs); }
    if (st != ZEUS_OK) { return st; }

    if (out_ret != NULL) {
        switch (fn->ret_type) {
            case IR_VOID: *out_ret = zeus_val_void(); break;
            case IR_I8:   *out_ret = zeus_val_i64((int8_t)rv.u64[0]); break;
            case IR_I16:  *out_ret = zeus_val_i64((int16_t)rv.u64[0]); break;
            case IR_I32:  *out_ret = zeus_val_i64((int32_t)rv.u64[0]); break;
            case IR_I64:  *out_ret = zeus_val_i64(rv.i64[0]); break;
            case IR_F32:  *out_ret = zeus_val_f32(rv.f32[0]); break;
            case IR_F64:  *out_ret = zeus_val_f64(rv.f64[0]); break;
            case IR_PTR:  *out_ret = zeus_val_ptr(rv.ptr); break;
            default:      *out_ret = zeus_val_u64(rv.u64[0]); break;
        }
    }
    return ZEUS_OK;
}

ZeusStatus zeus_interp_exec_ctors(ZeusInterpModule *im) {
    if (im == NULL) { return ZEUS_ERR_INVALID_ARG; }
    uint32_t cnt = 0u;
    for (uint32_t i = 0u; i < im->func_count; i++) {
        if (im->funcs[i].is_defined && im->funcs[i].is_constructor &&
            (im->funcs[i].name == NULL || strncmp(im->funcs[i].name, "__zeus_dtor_reg_", 16u) != 0)) {
            cnt++;
        }
    }
    if (cnt == 0u) { return ZEUS_OK; }
    uint32_t *order = (uint32_t *)malloc(cnt * sizeof(uint32_t));
    if (order == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
    uint32_t k = 0u;
    for (uint32_t i = 0u; i < im->func_count; i++) {
        if (im->funcs[i].is_defined && im->funcs[i].is_constructor &&
            (im->funcs[i].name == NULL || strncmp(im->funcs[i].name, "__zeus_dtor_reg_", 16u) != 0)) {
            order[k++] = i;
        }
    }
    for (uint32_t i = 1u; i < cnt; i++) {
        uint32_t key = order[i];
        uint32_t j = i;
        while (j > 0u && im->funcs[order[j - 1u]].ctor_priority > im->funcs[key].ctor_priority) {
            order[j] = order[j - 1u];
            j--;
        }
        order[j] = key;
    }
    ZeusStatus st = ZEUS_OK;
    for (uint32_t i = 0u; i < cnt && st == ZEUS_OK; i++) {
        st = zeus_interp_exec_func(im, order[i], NULL, 0u, NULL);
    }
    free(order);
    return st;
}

ZeusStatus zeus_interp_exec_dtors(ZeusInterpModule *im) {
    if (im == NULL) { return ZEUS_ERR_INVALID_ARG; }
    ZeusStatus st = ZEUS_OK;
    /* Run dynamic atexit handlers in LIFO order */
    while (im->atexit_count > 0u && st == ZEUS_OK) {
        uint32_t fi = im->atexit_fns[--im->atexit_count];
        if (fi < im->func_count && im->funcs[fi].is_defined) {
            st = zeus_interp_exec_func(im, fi, NULL, 0u, NULL);
        }
    }
    if (st != ZEUS_OK) { return st; }

    uint32_t cnt = 0u;
    for (uint32_t i = 0u; i < im->func_count; i++) {
        if (im->funcs[i].is_defined && im->funcs[i].is_destructor) { cnt++; }
    }
    if (cnt == 0u) { return ZEUS_OK; }
    uint32_t *order = (uint32_t *)malloc(cnt * sizeof(uint32_t));
    if (order == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
    uint32_t k = 0u;
    for (uint32_t i = 0u; i < im->func_count; i++) {
        if (im->funcs[i].is_defined && im->funcs[i].is_destructor) { order[k++] = i; }
    }
    for (uint32_t i = 1u; i < cnt; i++) {
        uint32_t key = order[i];
        uint32_t j = i;
        while (j > 0u && im->funcs[order[j - 1u]].dtor_priority > im->funcs[key].dtor_priority) {
            order[j] = order[j - 1u];
            j--;
        }
        order[j] = key;
    }
    for (uint32_t i = cnt; i > 0u && st == ZEUS_OK; i--) {
        st = zeus_interp_exec_func(im, order[i - 1u], NULL, 0u, NULL);
    }
    free(order);
    return st;
}

/* =========================================================================
 * Cooperative Resumable Coroutines (zero OS threads, 100% iOS / App Store safe)
 * ========================================================================= */

static void vm_val_to_reg(const ZeusVal *v, ZeusIrType expected_ty, ZeusVmReg *out) {
    memset(out, 0, sizeof(*out));
    if (v == NULL) { return; }
    switch (v->kind) {
        case ZEUS_VAL_I64:
            if (expected_ty == IR_F32) { out->f32[0] = (float)v->i64; }
            else if (expected_ty == IR_F64) { out->f64[0] = (double)v->i64; }
            else { out->i64[0] = v->i64; }
            break;
        case ZEUS_VAL_U64:
            if (expected_ty == IR_F32) { out->f32[0] = (float)v->u64; }
            else if (expected_ty == IR_F64) { out->f64[0] = (double)v->u64; }
            else { out->u64[0] = v->u64; }
            break;
        case ZEUS_VAL_F32:
            if (expected_ty == IR_F64) { out->f64[0] = (double)v->f32; }
            else { out->f32[0] = v->f32; }
            break;
        case ZEUS_VAL_F64:
            if (expected_ty == IR_F32) { out->f32[0] = (float)v->f64; }
            else { out->f64[0] = v->f64; }
            break;
        case ZEUS_VAL_PTR:
            out->ptr = v->ptr;
            break;
        case ZEUS_VAL_VOID:
        default:
            break;
    }
}

static ZeusVal vm_reg_to_ret_val(ZeusIrType ret_type, const ZeusVmReg *rv) {
    switch (ret_type) {
        case IR_VOID: return zeus_val_void();
        case IR_I8:   return zeus_val_i64((int8_t)rv->u64[0]);
        case IR_I16:  return zeus_val_i64((int16_t)rv->u64[0]);
        case IR_I32:  return zeus_val_i64((int32_t)rv->u64[0]);
        case IR_I64:  return zeus_val_i64(rv->i64[0]);
        case IR_F32:  return zeus_val_f32(rv->f32[0]);
        case IR_F64:  return zeus_val_f64(rv->f64[0]);
        case IR_PTR:  return zeus_val_ptr(rv->ptr);
        default:      return zeus_val_u64(rv->u64[0]);
    }
}

bool zeus_interp_vm_coro_alloc_buffers(ZeusInterpModule *im, ZeusInterpCoro *coro,
                                      size_t min_stack, size_t min_regs, size_t min_va,
                                      uint32_t min_frames) {
    size_t want_stk = im->stack_limit > 0u ? im->stack_limit : ZEUS_INTERP_CORO_STACK_CAP;
    size_t want_regs = im->reg_limit > 0u ? (size_t)im->reg_limit : ZEUS_INTERP_CORO_REG_CAP;
    uint32_t want_frames = im->call_depth_limit > 0u ? im->call_depth_limit : ZEUS_INTERP_MAX_CALL_DEPTH;
    if (min_stack > want_stk) {
        if (im->stack_limit > 0u) { return false; }
        want_stk = min_stack;
    }
    if (min_regs > want_regs) {
        if (im->reg_limit > 0u) { return false; }
        want_regs = min_regs;
    }
    if (min_frames > want_frames) {
        if (im->call_depth_limit > 0u) { return false; }
        want_frames = min_frames;
    }

    if (coro->stack_mem == NULL) {
        uint64_t alloc_u64 = 0u;
        if (!zeus_add_u64((uint64_t)want_stk, 64u, &alloc_u64) || alloc_u64 > (uint64_t)SIZE_MAX) {
            return false;
        }
        coro->stack_raw = (uint8_t *)calloc(1u, (size_t)alloc_u64);
        if (coro->stack_raw == NULL) { return false; }
        uintptr_t p = ((uintptr_t)coro->stack_raw + 63u) & ~(uintptr_t)63u;
        coro->stack_mem = (uint8_t *)p;
        coro->stack_cap = want_stk;
        coro->stack_top = 0u;
    }
    if (coro->reg_mem == NULL) {
        uint64_t rbytes = 0u;
        if (!zeus_mul_u64((uint64_t)want_regs, (uint64_t)sizeof(ZeusVmReg), &rbytes) ||
            rbytes > (uint64_t)SIZE_MAX) {
            return false;
        }
        coro->reg_mem = (ZeusVmReg *)calloc(want_regs, sizeof(ZeusVmReg));
        if (coro->reg_mem == NULL) { return false; }
        coro->reg_cap = want_regs;
        coro->reg_top = 0u;
    }
    if (min_va > 0u && coro->va_mem == NULL) {
        size_t want_va = ZEUS_INTERP_DEFAULT_VA_CAP;
        if (min_va > want_va) { want_va = min_va; }
        coro->va_mem = (uint8_t *)calloc(1u, want_va);
        if (coro->va_mem == NULL) { return false; }
        coro->va_cap = want_va;
        coro->va_top = 0u;
    }
    if (coro->frame_mem == NULL) {
        uint64_t fbytes = 0u;
        if (!zeus_mul_u64((uint64_t)want_frames, (uint64_t)sizeof(VmFrame), &fbytes) ||
            fbytes > (uint64_t)SIZE_MAX) {
            return false;
        }
        coro->frame_mem = calloc((size_t)want_frames, sizeof(VmFrame));
        if (coro->frame_mem == NULL) { return false; }
        coro->frame_cap = want_frames;
        coro->frame_top = 0u;
    }
    return true;
}

void zeus_interp_vm_link_coro(ZeusInterpModule *im, ZeusInterpCoro *coro) {
    if (im == NULL || coro == NULL) { return; }
    coro->next = im->coros_head;
    coro->prev = NULL;
    if (im->coros_head != NULL) {
        im->coros_head->prev = coro;
    }
    im->coros_head = coro;
}

static bool vm_coro_ensure_buffers(ZeusInterpModule *im, ZeusInterpCoro *coro) {
    return zeus_interp_vm_coro_alloc_buffers(im, coro, 0u, 0u, 0u, 0u);
}

ZeusInterpCoro *zeus_interp_vm_coro_new(ZeusContext *ctx, ZeusInterpModule *im, uint32_t func_idx,
                                      const ZeusVal *args, size_t arg_count) {
    if (im == NULL || (ctx == NULL && im->owner_vm_inst == NULL) ||
        func_idx >= im->func_count ||
        !im->funcs[func_idx].is_defined) {
        return NULL;
    }
    if (im->funcs[func_idx].ret_abi.kind != ABI_SCALAR) {
        if (im->diags != NULL) {
            ZeusSourceLoc loc = {im->funcs[func_idx].name, 0u, 0u, 0u, 0u};
            zeus_diag_emit(im->diags, ZEUS_DIAG_ERROR, loc,
                          "interpreter coroutine: aggregate-returning entry functions are unsupported");
        }
        return NULL;
    }
    if (arg_count > 0u && args == NULL) { return NULL; }
    if (arg_count > UINT32_MAX) { return NULL; }

    ZeusInterpCoro *coro = (ZeusInterpCoro *)calloc(1u, sizeof(ZeusInterpCoro));
    if (coro == NULL) { return NULL; }

    if (arg_count > 0u) {
        coro->init_args = (ZeusVmReg *)calloc(arg_count, sizeof(ZeusVmReg));
        if (coro->init_args == NULL) {
            free(coro);
            return NULL;
        }
        for (size_t i = 0u; i < arg_count; i++) {
            vm_val_to_reg(&args[i], IR_I64, &coro->init_args[i]);
            /* Preserve exact ZeusVal float/ptr kinds without coercing */
            if (args[i].kind == ZEUS_VAL_F32) {
                memset(&coro->init_args[i], 0, sizeof(ZeusVmReg));
                coro->init_args[i].f32[0] = args[i].f32;
            } else if (args[i].kind == ZEUS_VAL_F64) {
                memset(&coro->init_args[i], 0, sizeof(ZeusVmReg));
                coro->init_args[i].f64[0] = args[i].f64;
            } else if (args[i].kind == ZEUS_VAL_PTR) {
                memset(&coro->init_args[i], 0, sizeof(ZeusVmReg));
                coro->init_args[i].ptr = args[i].ptr;
            }
        }
        coro->init_arg_count = (uint32_t)arg_count;
    }

    coro->ctx = ctx;
    coro->im = im;
    coro->func_idx = func_idx;
    coro->state = ZEUS_CORO_READY;
    coro->last_status = ZEUS_OK;
    coro->yield_val = zeus_val_void();

    /* Link into module's coroutine list */
    coro->next = im->coros_head;
    if (im->coros_head != NULL) {
        im->coros_head->prev = coro;
    }
    im->coros_head = coro;
    return coro;
}

void zeus_interp_vm_coro_free(ZeusInterpCoro *coro) {
    if (coro == NULL) { return; }
    if (coro->state == ZEUS_CORO_RUNNING) {
        /* Defer actual free until zeus_interp_vm_coro_resume unwinds safely */
        coro->pending_free = true;
        coro->state = ZEUS_CORO_FAULTED;
        return;
    }
    if (coro->im != NULL) {
        vm_jmp_prune_coro(coro->im, coro);
        if (coro->im->active_coro == coro) {
            coro->im->active_coro = NULL;
        }
        if (coro->prev != NULL) {
            coro->prev->next = coro->next;
        } else if (coro->im->coros_head == coro) {
            coro->im->coros_head = coro->next;
        }
        if (coro->next != NULL) {
            coro->next->prev = coro->prev;
        }
        coro->im = NULL;
        coro->ctx = NULL;
        coro->prev = NULL;
        coro->next = NULL;
    }
    free(coro->init_args);
    free(coro->stack_raw);
    free(coro->reg_mem);
    free(coro->va_mem);
    free(coro->va_spans);
    free(coro->frame_mem);
    free(coro);
}

ZeusInterpCoroState zeus_interp_vm_coro_state(const ZeusInterpCoro *coro) {
    if (coro == NULL) { return ZEUS_CORO_FAULTED; }
    return coro->state;
}

void zeus_interp_vm_detach_all_coros(ZeusInterpModule *im) {
    if (im == NULL) { return; }
    ZeusInterpCoro *c = im->coros_head;
    while (c != NULL) {
        ZeusInterpCoro *nx = c->next;
        c->im = NULL;
        c->ctx = NULL;
        c->prev = NULL;
        c->next = NULL;
        if (c->state == ZEUS_CORO_READY || c->state == ZEUS_CORO_RUNNING ||
            c->state == ZEUS_CORO_SUSPENDED) {
            c->state = ZEUS_CORO_FAULTED;
        }
        c = nx;
    }
    im->coros_head = NULL;
    im->active_coro = NULL;
}

bool zeus_interp_vm_has_active_coro(const ZeusInterpModule *im) {
    if (im == NULL) { return false; }
    for (const ZeusInterpCoro *c = im->coros_head; c != NULL; c = c->next) {
        if (c->state == ZEUS_CORO_RUNNING || c->state == ZEUS_CORO_SUSPENDED) {
            return true;
        }
    }
    return false;
}

ZeusStatus zeus_interp_vm_yield(ZeusInterpModule *im, const ZeusVal *yield_val) {
    if (im == NULL) { return ZEUS_ERR_INVALID_ARG; }
    ZeusInterpCoro *coro = im->active_coro;
    if (coro == NULL || coro->state != ZEUS_CORO_RUNNING || coro->c_nesting > 0u) {
        return ZEUS_ERR_INVALID_ARG;
    }
    coro->yield_requested = true;
    coro->yield_val = (yield_val != NULL) ? *yield_val : zeus_val_void();
    return ZEUS_ERR_YIELDED;
}

void zeus_interp_vm_coro_set_step_limit(ZeusInterpCoro *coro, uint64_t max_steps) {
    if (coro != NULL) { coro->step_limit = max_steps; }
}

uint64_t zeus_interp_vm_coro_get_step_limit(const ZeusInterpCoro *coro) {
    return coro != NULL ? coro->step_limit : 0u;
}

uint64_t zeus_interp_vm_coro_get_steps_executed(const ZeusInterpCoro *coro) {
    return coro != NULL ? coro->steps_executed : 0u;
}

void zeus_interp_vm_coro_reset_steps(ZeusInterpCoro *coro) {
    if (coro != NULL) { coro->steps_executed = 0u; }
}

ZeusStatus zeus_interp_vm_coro_resume(ZeusInterpCoro *coro, const ZeusVal *resume_val,
                                    ZeusVal *out_val) {
    if (coro == NULL || coro->im == NULL ||
        (coro->ctx == NULL && coro->im->owner_vm_inst == NULL)) {
        return ZEUS_ERR_INVALID_ARG;
    }
    if (coro->state != ZEUS_CORO_READY && coro->state != ZEUS_CORO_SUSPENDED) {
        return ZEUS_ERR_INVALID_ARG;
    }
    ZeusInterpModule *im = coro->im;
    if (coro->func_idx >= im->func_count || !im->funcs[coro->func_idx].is_defined) {
        coro->state = ZEUS_CORO_FAULTED;
        return ZEUS_ERR_INVALID_ARG;
    }

    bool was_ready = (coro->state == ZEUS_CORO_READY);
    if (was_ready) {
        if (!vm_coro_ensure_buffers(im, coro)) {
            coro->state = ZEUS_CORO_FAULTED;
            coro->last_status = ZEUS_ERR_OUT_OF_MEMORY;
            return ZEUS_ERR_OUT_OF_MEMORY;
        }
        const ZeusInterpFunc *f0 = &im->funcs[coro->func_idx];
        size_t f0_al = f0->frame_align > 0u ? (size_t)f0->frame_align : 16u;
        size_t f0_sb = vm_align_stack_off(coro->stack_mem, 0u, f0_al);
        size_t coro_eff_stk = (im->stack_limit > 0u && im->stack_limit < coro->stack_cap)
                                  ? im->stack_limit
                                  : coro->stack_cap;
        size_t coro_eff_reg = (im->reg_limit > 0u && (size_t)im->reg_limit < coro->reg_cap)
                                  ? (size_t)im->reg_limit
                                  : coro->reg_cap;
        if ((uint64_t)coro->init_arg_count + (uint64_t)f0->reg_count > (uint64_t)coro_eff_reg ||
            f0_sb > coro_eff_stk ||
            (uint64_t)f0->frame_size > (uint64_t)(coro_eff_stk - f0_sb) ||
            coro->frame_cap < 1u) {
            coro->state = ZEUS_CORO_FAULTED;
            coro->last_status = ZEUS_ERR_LIMIT;
            return ZEUS_ERR_LIMIT;
        }
        if (coro->init_arg_count > 0u) {
            memcpy(coro->reg_mem, coro->init_args,
                   (size_t)coro->init_arg_count * sizeof(ZeusVmReg));
        }
        VmFrame *f = (VmFrame *)coro->frame_mem;
        f[0].func_idx = coro->func_idx;
        f[0].frame_id = ++im->next_frame_id;
        f[0].pc = 0u;
        f[0].call_dst_reg = 0u;
        f[0].reg_base = (size_t)coro->init_arg_count;
        f[0].stack_base = f0_sb;
        f[0].saved_stack_top = 0u;
        f[0].saved_reg_top = 0u;
        f[0].saved_va_top = 0u;
        f[0].saved_va_span_count = 0u;
        f[0].ret_agg_ptr = NULL;
        f[0].incoming_args = coro->init_arg_count > 0u ? coro->reg_mem : NULL;
        f[0].incoming_argc = coro->init_arg_count;
        f[0].va_ptr = NULL;
        f[0].va_end = NULL;

        coro->reg_top = (size_t)coro->init_arg_count + (size_t)f0->reg_count;
        coro->stack_top = f0_sb + (size_t)f0->frame_size;
        coro->va_top = 0u;
        coro->va_span_count = 0u;
        coro->frame_top = 1u;
    } else {
        /* Resuming from SUSPENDED */
        if (coro->frame_top == 0u || coro->frame_mem == NULL) {
            coro->state = ZEUS_CORO_FAULTED;
            return ZEUS_ERR_INVALID_ARG;
        }
        if (!coro->step_paused) {
            VmFrame *top_fr = &((VmFrame *)coro->frame_mem)[coro->frame_top - 1u];
            if (coro->yield_ret_type != IR_VOID &&
                coro->yield_dst_reg != ZEUS_IR_NONE &&
                coro->yield_dst_reg < im->funcs[top_fr->func_idx].reg_count &&
                top_fr->reg_base + coro->yield_dst_reg < coro->reg_cap) {
                ZeusVmReg rval;
                vm_val_to_reg(resume_val, coro->yield_ret_type, &rval);
                coro->reg_mem[top_fr->reg_base + coro->yield_dst_reg] = rval;
            }
        } else {
            coro->step_paused = false;
        }
    }

    /* Save module's active execution buffers on C stack & swap in coroutine buffers */
    uint8_t *sav_stack_raw = im->stack_raw;
    uint8_t *sav_stack_mem = im->stack_mem;
    size_t sav_stack_cap = im->stack_cap;
    size_t sav_stack_top = im->stack_top;
    ZeusVmReg *sav_reg_mem = im->reg_mem;
    size_t sav_reg_cap = im->reg_cap;
    size_t sav_reg_top = im->reg_top;
    uint8_t *sav_va_mem = im->va_mem;
    size_t sav_va_cap = im->va_cap;
    size_t sav_va_top = im->va_top;
    ZeusInterpVaSpan *sav_va_spans = im->va_spans;
    uint32_t sav_va_span_count = im->va_span_count;
    uint32_t sav_va_span_cap = im->va_span_cap;
    void *sav_frame_mem = im->frame_mem;
    uint32_t sav_frame_cap = im->frame_cap;
    uint32_t sav_frame_top = im->frame_top;
    ZeusInterpCoro *sav_active_coro = im->active_coro;
    uint64_t sav_step_limit = im->step_limit;
    uint64_t sav_steps_exec = im->steps_executed;
    bool sav_using_coro_budget = im->using_coro_step_budget;
    bool use_coro_budget = (coro->step_limit > 0u);

    /* Ensure module's own step budget is preserved cleanly across nested coroutines */
    if (!sav_using_coro_budget) {
        im->mod_step_limit = im->step_limit;
        im->mod_steps_executed = im->steps_executed;
    }

    im->stack_raw = coro->stack_raw;
    im->stack_mem = coro->stack_mem;
    im->stack_cap = coro->stack_cap;
    im->stack_top = coro->stack_top;
    im->reg_mem = coro->reg_mem;
    im->reg_cap = coro->reg_cap;
    im->reg_top = coro->reg_top;
    im->va_mem = coro->va_mem;
    im->va_cap = coro->va_cap;
    im->va_top = coro->va_top;
    im->va_spans = coro->va_spans;
    im->va_span_count = coro->va_span_count;
    im->va_span_cap = coro->va_span_cap;
    im->frame_mem = coro->frame_mem;
    im->frame_cap = coro->frame_cap;
    im->frame_top = coro->frame_top;
    im->active_coro = coro;
    uint64_t mod_steps_before = im->mod_steps_executed;
    if (use_coro_budget) {
        uint64_t eff_limit = coro->step_limit;
        if (im->mod_step_limit > 0u && eff_limit > im->mod_step_limit) {
            eff_limit = im->mod_step_limit;
        }
        im->step_limit = eff_limit;
        im->steps_executed = coro->steps_executed;
        im->using_coro_step_budget = true;
    } else {
        im->step_limit = im->mod_step_limit;
        im->steps_executed = im->mod_steps_executed;
        im->using_coro_step_budget = false;
    }

    coro->state = ZEUS_CORO_RUNNING;
    coro->yield_requested = false;
    coro->yield_val = zeus_val_void();

    uint32_t lim_depth = im->frame_cap;
    if (im->call_depth_limit > 0u && im->call_depth_limit < lim_depth) {
        lim_depth = im->call_depth_limit;
    }

    ZeusVmReg final_ret;
    memset(&final_ret, 0, sizeof(final_ret));
    ZeusStatus st = vm_exec_frames(im, 0u, im->frame_top, lim_depth, lim_depth,
                                  0u, 0u, 0u, coro, &final_ret);

    /* Save potentially grown/updated coroutine buffers back out of module */
    if (use_coro_budget) {
        coro->steps_executed = im->steps_executed;
        im->step_limit = sav_step_limit;
        im->steps_executed = sav_steps_exec;
    } else {
        uint64_t delta = (im->steps_executed >= mod_steps_before)
                             ? (im->steps_executed - mod_steps_before)
                             : 0u;
        coro->steps_executed += delta;
        im->mod_steps_executed = im->steps_executed;
        if (sav_using_coro_budget) {
            im->step_limit = sav_step_limit;
            im->steps_executed = sav_steps_exec;
        }
    }
    im->using_coro_step_budget = sav_using_coro_budget;
    coro->stack_raw = im->stack_raw;
    coro->stack_mem = im->stack_mem;
    coro->stack_cap = im->stack_cap;
    coro->stack_top = im->stack_top;
    coro->reg_mem = im->reg_mem;
    coro->reg_cap = im->reg_cap;
    coro->reg_top = im->reg_top;
    coro->va_mem = im->va_mem;
    coro->va_cap = im->va_cap;
    coro->va_top = im->va_top;
    coro->va_spans = im->va_spans;
    coro->va_span_count = im->va_span_count;
    coro->va_span_cap = im->va_span_cap;
    coro->frame_mem = im->frame_mem;
    coro->frame_cap = im->frame_cap;
    coro->frame_top = im->frame_top;

    /* Restore module's previous execution buffers */
    im->stack_raw = sav_stack_raw;
    im->stack_mem = sav_stack_mem;
    im->stack_cap = sav_stack_cap;
    im->stack_top = sav_stack_top;
    im->reg_mem = sav_reg_mem;
    im->reg_cap = sav_reg_cap;
    im->reg_top = sav_reg_top;
    im->va_mem = sav_va_mem;
    im->va_cap = sav_va_cap;
    im->va_top = sav_va_top;
    im->va_spans = sav_va_spans;
    im->va_span_count = sav_va_span_count;
    im->va_span_cap = sav_va_span_cap;
    im->frame_mem = sav_frame_mem;
    im->frame_cap = sav_frame_cap;
    im->frame_top = sav_frame_top;
    im->active_coro = sav_active_coro;

    if (coro->pending_free) {
        coro->state = ZEUS_CORO_FAULTED;
        zeus_interp_vm_coro_free(coro);
        return ZEUS_ERR_TRAP;
    }

    coro->last_status = st;
    if (st == ZEUS_ERR_YIELDED) {
        coro->state = ZEUS_CORO_SUSPENDED;
        coro->step_paused = false;
        if (out_val != NULL) {
            *out_val = coro->yield_val;
        }
    } else if (st == ZEUS_OK) {
        coro->state = ZEUS_CORO_DONE;
        if (out_val != NULL) {
            *out_val = vm_reg_to_ret_val(im->funcs[coro->func_idx].ret_type, &final_ret);
        }
    } else if (st == ZEUS_ERR_LIMIT && coro->step_paused) {
        coro->state = ZEUS_CORO_SUSPENDED;
    } else {
        coro->state = ZEUS_CORO_FAULTED;
    }
    return st;
}
