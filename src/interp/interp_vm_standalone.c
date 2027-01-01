/*
 * Ultra-tiny standalone VM-only ZeusContext implementation for libzeus_vm.a (< 250 KiB).
 * Zero frontend (lexer/CPP/parser/Safe C), zero IR/optimizer, zero native/WASM backends,
 * zero JIT/exec-mem/dynamic-loader/shell/termios (100% iOS / App Store safe).
 */

#include "core/arena.h"
#include "core/diag.h"
#include "core/zeus_core.h"
#include "core/target.h"
#include "interp/interp.h"
#include "zeus.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct VmHostSym {
    const char *name;
    void *addr;
    struct VmHostSym *next;
} VmHostSym;

struct ZeusContext {
    ZeusArena session_arena;
    ZeusDiagList diags;
    const ZeusTarget *target;

    VmHostSym *host_sym_head;
    ZeusInterpHostEntry *interp_host_head;
    ZeusInterpHostRegion *interp_host_regions;
    size_t interp_host_region_count;
    size_t interp_host_region_cap;

    uint64_t interp_step_limit;
    size_t interp_heap_limit;
    size_t interp_stack_limit;
    uint32_t interp_reg_limit;
    uint32_t interp_call_depth_limit;
    uint32_t sandbox_flags;
    uint32_t safec_flags;
    ZeusSafeCBoundsMode safec_bounds_mode;
    uint32_t ubsan_flags;

    bool has_interp;
    ZeusInterpModule interp;
};

const char *zeus_version(void) {
    return ZEUS_VERSION_STRING;
}

void zeus_free_buffer(void *buf) {
    free(buf);
}

ZeusContext *zeus_new(void) {
    ZeusContext *ctx = (ZeusContext *)calloc(1u, sizeof(ZeusContext));
    if (ctx == NULL) { return NULL; }
    zeus_arena_init(&ctx->session_arena, 4u * 1024u);
    zeus_diag_init(&ctx->diags, &ctx->session_arena);
    zeus_interp_init(&ctx->interp);
    ctx->target = zeus_target_get(ZEUS_TARGET_HOST);
    return ctx;
}

void zeus_free(ZeusContext *ctx) {
    if (ctx == NULL) { return; }
    zeus_interp_clear_host_regions(ctx);
    zeus_interp_free(&ctx->interp);
    zeus_diag_free(&ctx->diags);
    zeus_arena_free(&ctx->session_arena);
    free(ctx);
}

ZeusStatus zeus_set_target(ZeusContext *ctx, ZeusTargetKind target) {
    if (ctx == NULL) { return ZEUS_ERR_INVALID_ARG; }
    const ZeusTarget *desc = zeus_target_get(target);
    if (desc == NULL) { return ZEUS_ERR_INVALID_ARG; }
    ctx->target = desc;
    return ZEUS_OK;
}

ZeusStatus zeus_set_target_name(ZeusContext *ctx, const char *triple) {
    if (ctx == NULL || triple == NULL) { return ZEUS_ERR_INVALID_ARG; }
    ZeusTargetKind kind = ZEUS_TARGET_HOST;
    if (!zeus_target_parse_name(triple, &kind)) { return ZEUS_ERR_INVALID_ARG; }
    return zeus_set_target(ctx, kind);
}

ZeusTargetKind zeus_get_target(const ZeusContext *ctx) {
    return (ctx != NULL && ctx->target != NULL) ? ctx->target->kind : ZEUS_TARGET_HOST;
}

const char *zeus_target_name(ZeusTargetKind target) {
    const ZeusTarget *desc = zeus_target_get(target);
    return desc != NULL ? desc->name : "unknown";
}

void zeus_set_safe_c(ZeusContext *ctx, uint32_t flags, ZeusSafeCBoundsMode bounds_mode) {
    if (ctx == NULL) { return; }
    ctx->safec_flags = flags;
    ctx->safec_bounds_mode = bounds_mode;
}

uint32_t zeus_get_safe_c_flags(const ZeusContext *ctx) {
    return ctx != NULL ? ctx->safec_flags : ZEUS_SAFEC_NONE;
}

ZeusSafeCBoundsMode zeus_get_safe_c_bounds_mode(const ZeusContext *ctx) {
    return ctx != NULL ? ctx->safec_bounds_mode : ZEUS_SAFEC_BOUNDS_DEFAULT;
}

void zeus_set_ubsan(ZeusContext *ctx, uint32_t flags) {
    if (ctx != NULL) { ctx->ubsan_flags = flags; }
}

uint32_t zeus_get_ubsan(const ZeusContext *ctx) {
    return ctx != NULL ? ctx->ubsan_flags : ZEUS_UBSAN_NONE;
}

void zeus_set_diag_cb(ZeusContext *ctx, ZeusDiagFn cb, void *userdata) {
    if (ctx != NULL) { zeus_diag_set_cb(&ctx->diags, cb, userdata); }
}

void zeus_set_color_mode(ZeusContext *ctx, ZeusColorMode mode) {
    if (ctx != NULL) { ctx->diags.color_mode = mode; }
}

void zeus_print_diag(const ZeusContext *ctx, const ZeusDiag *diag, void *file_stream) {
    if (diag == NULL || file_stream == NULL) { return; }
    zeus_diag_print_ex(diag, ctx != NULL ? &ctx->diags : NULL, (FILE *)file_stream);
}

size_t zeus_format_diags(const ZeusContext *ctx, char *buf, size_t cap) {
    if (buf != NULL && cap > 0u) { buf[0] = '\0'; }
    if (ctx == NULL) { return 0u; }
    size_t total = 0u;
    for (size_t i = 0u; i < ctx->diags.count; i++) {
        const ZeusDiag *d = &ctx->diags.items[i];
        const char *sev = (d->severity == ZEUS_DIAG_WARNING) ? "warning"
                        : (d->severity == ZEUS_DIAG_NOTE)    ? "note"
                                                            : "error";
        const char *fn = (d->loc.filename != NULL && d->loc.filename[0] != '\0')
                             ? d->loc.filename : "<zeus>";
        const char *msg = d->message != NULL ? d->message : "";
        char *dst = (buf != NULL && total < cap) ? (buf + total) : NULL;
        size_t rem = (buf != NULL && total < cap) ? (cap - total) : 0u;
        int n = snprintf(dst, rem, "%s: %s: %s\n", fn, sev, msg);
        if (n > 0) { total += (size_t)n; }
    }
    if (buf != NULL && cap > 0u) {
        buf[total < cap ? total : (cap - 1u)] = '\0';
    }
    return total;
}

size_t zeus_diag_count(const ZeusContext *ctx) {
    return ctx != NULL ? ctx->diags.count : 0u;
}

size_t zeus_error_count(const ZeusContext *ctx) {
    return ctx != NULL ? ctx->diags.error_count : 0u;
}

const ZeusDiag *zeus_diag_get(const ZeusContext *ctx, size_t index) {
    if (ctx == NULL || index >= ctx->diags.count) { return NULL; }
    return &ctx->diags.items[index];
}

void zeus_clear_diags(ZeusContext *ctx) {
    if (ctx == NULL) { return; }
    ctx->diags.count = 0u;
    ctx->diags.error_count = 0u;
}

ZeusStatus zeus_add_symbol(ZeusContext *ctx, const char *name, void *addr) {
    if (ctx == NULL || name == NULL || name[0] == '\0') { return ZEUS_ERR_INVALID_ARG; }
    for (VmHostSym *s = ctx->host_sym_head; s != NULL; s = s->next) {
        if (strcmp(s->name, name) == 0) { s->addr = addr; return ZEUS_OK; }
    }
    VmHostSym *node = ZEUS_ARENA_NEW(&ctx->session_arena, VmHostSym);
    if (node == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
    node->name = zeus_arena_strdup(&ctx->session_arena, name);
    if (node->name == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
    node->addr = addr;
    node->next = ctx->host_sym_head;
    ctx->host_sym_head = node;
    return ZEUS_OK;
}

static void *vm_host_sym_cb(const char *name, void *ud) {
    const ZeusContext *ctx = (const ZeusContext *)ud;
    if (ctx == NULL || name == NULL) { return NULL; }
    for (const VmHostSym *s = ctx->host_sym_head; s != NULL; s = s->next) {
        if (strcmp(s->name, name) == 0) { return s->addr; }
    }
    return NULL;
}

void zeus_set_sandbox(ZeusContext *ctx, uint32_t sandbox_flags) {
    if (ctx == NULL) { return; }
    ctx->sandbox_flags = sandbox_flags;
    if (ctx->has_interp) { ctx->interp.sandbox_flags = sandbox_flags; }
}

uint32_t zeus_get_sandbox(const ZeusContext *ctx) {
    return ctx != NULL ? ctx->sandbox_flags : ZEUS_SANDBOX_NONE;
}

ZeusStatus zeus_interp_save_bytecode(ZeusContext *ctx, uint8_t **out_buf, size_t *out_len) {
    if (ctx == NULL || !ctx->has_interp) { return ZEUS_ERR_INVALID_ARG; }
    return zeus_zbc_save(&ctx->interp, out_buf, out_len, &ctx->diags);
}

ZeusStatus zeus_interp_save_bytecode_file(ZeusContext *ctx, const char *path) {
    if (ctx == NULL || path == NULL || path[0] == '\0' || !ctx->has_interp) {
        return ZEUS_ERR_INVALID_ARG;
    }
    uint8_t *buf = NULL;
    size_t len = 0u;
    ZeusStatus st = zeus_interp_save_bytecode(ctx, &buf, &len);
    if (st != ZEUS_OK) { return st; }
    FILE *fp = fopen(path, "wb");
    if (fp == NULL) { free(buf); return ZEUS_ERR_IO; }
    bool wok = (len == 0u || fwrite(buf, 1u, len, fp) == len);
    int crc = fclose(fp);
    free(buf);
    return (wok && crc == 0) ? ZEUS_OK : ZEUS_ERR_IO;
}

ZeusStatus zeus_interp_load_bytecode(ZeusContext *ctx, const uint8_t *buf, size_t len) {
    if (ctx == NULL || buf == NULL || len == 0u) { return ZEUS_ERR_INVALID_ARG; }
    if (ctx->has_interp &&
        (ctx->interp.frame_top > 0u || ctx->interp.active_coro != NULL ||
         zeus_interp_vm_has_active_coro(&ctx->interp))) {
        ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
        zeus_diag_emit(&ctx->diags, ZEUS_DIAG_ERROR, loc,
                      "interpreter: cannot load bytecode while execution or coroutines are active");
        return ZEUS_ERR_INVALID_ARG;
    }
    ctx->interp.sandbox_flags = ctx->sandbox_flags;
    ctx->interp.safec_enabled = (ctx->safec_flags & ZEUS_SAFEC_ENABLE) != 0u;
    ctx->interp.ubsan_enabled = (ctx->ubsan_flags != 0u);
    ctx->interp.heap_limit = ctx->interp_heap_limit;
    ctx->interp.stack_limit = ctx->interp_stack_limit;
    ctx->interp.reg_limit = ctx->interp_reg_limit;
    ctx->interp.call_depth_limit = ctx->interp_call_depth_limit;
    ctx->interp.host_regions = ctx->interp_host_regions;
    ctx->interp.host_region_count = ctx->interp_host_region_count;

    ZeusStatus st = zeus_zbc_load(&ctx->interp, buf, len, vm_host_sym_cb, ctx, &ctx->diags);
    if (st != ZEUS_OK) { return st; }

    ctx->interp.owner_ctx = ctx;
    ctx->interp.host_fns = ctx->interp_host_head;
    ctx->interp.host_regions = ctx->interp_host_regions;
    ctx->interp.host_region_count = ctx->interp_host_region_count;
    ctx->interp.step_limit = ctx->interp_step_limit;
    ctx->interp.heap_limit = ctx->interp_heap_limit;
    ctx->interp.stack_limit = ctx->interp_stack_limit;
    ctx->interp.reg_limit = ctx->interp_reg_limit;
    ctx->interp.call_depth_limit = ctx->interp_call_depth_limit;
    ctx->interp.sandbox_flags = ctx->sandbox_flags;
    ctx->interp.steps_executed = 0u;
    ctx->has_interp = true;
    return ZEUS_OK;
}

ZeusStatus zeus_interp_load_bytecode_file(ZeusContext *ctx, const char *path) {
    if (ctx == NULL || path == NULL || path[0] == '\0') { return ZEUS_ERR_INVALID_ARG; }
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) { return ZEUS_ERR_IO; }
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return ZEUS_ERR_IO; }
    long fsz = ftell(fp);
    if (fsz <= 0 || fseek(fp, 0, SEEK_SET) != 0) { fclose(fp); return ZEUS_ERR_IO; }
    size_t len = (size_t)fsz;
    uint8_t *buf = (uint8_t *)malloc(len);
    if (buf == NULL) { fclose(fp); return ZEUS_ERR_OUT_OF_MEMORY; }
    if (fread(buf, 1u, len, fp) != len) { free(buf); fclose(fp); return ZEUS_ERR_IO; }
    fclose(fp);
    ZeusStatus st = zeus_interp_load_bytecode(ctx, buf, len);
    free(buf);
    return st;
}

ZeusStatus zeus_interp_run_constructors(ZeusContext *ctx) {
    if (ctx == NULL || !ctx->has_interp) { return ZEUS_ERR_INVALID_ARG; }
    ctx->interp.host_fns = ctx->interp_host_head;
    ctx->interp.step_limit = ctx->interp_step_limit;
    ctx->interp.heap_limit = ctx->interp_heap_limit;
    ctx->interp.sandbox_flags = ctx->sandbox_flags;
    return zeus_interp_exec_ctors(&ctx->interp);
}

ZeusStatus zeus_interp_run_destructors(ZeusContext *ctx) {
    if (ctx == NULL || !ctx->has_interp) { return ZEUS_ERR_INVALID_ARG; }
    ctx->interp.host_fns = ctx->interp_host_head;
    ctx->interp.step_limit = ctx->interp_step_limit;
    ctx->interp.heap_limit = ctx->interp_heap_limit;
    ctx->interp.sandbox_flags = ctx->sandbox_flags;
    return zeus_interp_exec_dtors(&ctx->interp);
}

ZeusInterpFn zeus_interp_get_fn(const ZeusContext *ctx, const char *fn_name) {
    if (ctx == NULL || fn_name == NULL || !ctx->has_interp) { return ZEUS_INTERP_FN_INVALID; }
    return (ZeusInterpFn)zeus_interp_find_func(&ctx->interp, fn_name);
}

ZeusStatus zeus_interp_call_fn(ZeusContext *ctx, ZeusInterpFn fn,
                             const ZeusVal *args, size_t arg_count, ZeusVal *out_ret) {
    if (ctx == NULL || !ctx->has_interp || fn < 0) { return ZEUS_ERR_INVALID_ARG; }
    return zeus_interp_exec_func(&ctx->interp, (uint32_t)fn, args, arg_count, out_ret);
}

ZeusStatus zeus_interp_call(ZeusContext *ctx, const char *fn_name,
                          const ZeusVal *args, size_t arg_count, ZeusVal *out_ret) {
    if (ctx == NULL || fn_name == NULL || !ctx->has_interp) { return ZEUS_ERR_INVALID_ARG; }
    ZeusInterpFn fi = zeus_interp_get_fn(ctx, fn_name);
    if (fi < 0) {
        ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
        zeus_diag_emitf(&ctx->diags, ZEUS_DIAG_ERROR, loc,
                       "interpreter: function '%s' not found", fn_name);
        return ZEUS_ERR_JIT;
    }
    return zeus_interp_exec_func(&ctx->interp, (uint32_t)fi, args, arg_count, out_ret);
}

void zeus_interp_set_step_limit(ZeusContext *ctx, uint64_t max_steps) {
    if (ctx == NULL) { return; }
    ctx->interp_step_limit = max_steps;
    if (ctx->has_interp) { ctx->interp.step_limit = max_steps; }
}
uint64_t zeus_interp_get_step_limit(const ZeusContext *ctx) {
    return ctx != NULL ? ctx->interp_step_limit : 0u;
}
uint64_t zeus_interp_get_steps_executed(const ZeusContext *ctx) {
    return (ctx != NULL && ctx->has_interp) ? ctx->interp.steps_executed : 0u;
}
void zeus_interp_reset_steps(ZeusContext *ctx) {
    if (ctx != NULL && ctx->has_interp) { ctx->interp.steps_executed = 0u; }
}
void zeus_interp_set_heap_limit(ZeusContext *ctx, size_t max_bytes) {
    if (ctx == NULL) { return; }
    ctx->interp_heap_limit = max_bytes;
    if (ctx->has_interp) { ctx->interp.heap_limit = max_bytes; }
}
size_t zeus_interp_get_heap_limit(const ZeusContext *ctx) {
    return ctx != NULL ? ctx->interp_heap_limit : 0u;
}
size_t zeus_interp_get_heap_used(const ZeusContext *ctx) {
    return (ctx != NULL && ctx->has_interp) ? ctx->interp.guest_heap_used : 0u;
}
void zeus_interp_set_stack_limit(ZeusContext *ctx, size_t max_bytes) {
    if (ctx == NULL) { return; }
    ctx->interp_stack_limit = max_bytes;
    if (ctx->has_interp) { ctx->interp.stack_limit = max_bytes; }
}
size_t zeus_interp_get_stack_limit(const ZeusContext *ctx) {
    return ctx != NULL ? ctx->interp_stack_limit : 0u;
}
void zeus_interp_set_reg_limit(ZeusContext *ctx, uint32_t max_regs) {
    if (ctx == NULL) { return; }
    ctx->interp_reg_limit = max_regs;
    if (ctx->has_interp) { ctx->interp.reg_limit = max_regs; }
}
uint32_t zeus_interp_get_reg_limit(const ZeusContext *ctx) {
    return ctx != NULL ? ctx->interp_reg_limit : 0u;
}
void zeus_interp_set_call_depth_limit(ZeusContext *ctx, uint32_t max_depth) {
    if (ctx == NULL) { return; }
    ctx->interp_call_depth_limit = max_depth;
    if (ctx->has_interp) { ctx->interp.call_depth_limit = max_depth; }
}
uint32_t zeus_interp_get_call_depth_limit(const ZeusContext *ctx) {
    return ctx != NULL ? ctx->interp_call_depth_limit : 0u;
}

ZeusStatus zeus_interp_add_host_fn(ZeusContext *ctx, const char *name,
                                 ZeusInterpHostFn fn, void *userdata) {
    if (ctx == NULL || name == NULL || name[0] == '\0' || fn == NULL) {
        return ZEUS_ERR_INVALID_ARG;
    }
    for (ZeusInterpHostEntry *e = ctx->interp_host_head; e != NULL; e = e->next) {
        if (strcmp(e->name, name) == 0) {
            e->fn = fn;
            e->userdata = userdata;
            return ZEUS_OK;
        }
    }
    ZeusInterpHostEntry *node = ZEUS_ARENA_NEW(&ctx->session_arena, ZeusInterpHostEntry);
    if (node == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
    node->name = zeus_arena_strdup(&ctx->session_arena, name);
    if (node->name == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
    node->fn = fn;
    node->userdata = userdata;
    node->next = ctx->interp_host_head;
    ctx->interp_host_head = node;
    if (ctx->has_interp) { ctx->interp.host_fns = ctx->interp_host_head; }
    return ZEUS_OK;
}

ZeusStatus zeus_interp_add_host_fns(ZeusContext *ctx,
                                  const ZeusInterpHostFnDesc *table, size_t count) {
    if (ctx == NULL || (count > 0u && table == NULL)) { return ZEUS_ERR_INVALID_ARG; }
    for (size_t i = 0u; i < count; i++) {
        ZeusStatus st = zeus_interp_add_host_fn(ctx, table[i].name,
                                                table[i].fn, table[i].userdata);
        if (st != ZEUS_OK) { return st; }
    }
    return ZEUS_OK;
}

ZeusStatus zeus_interp_allow_host_region(ZeusContext *ctx, const void *base, size_t len, bool writable) {
    if (ctx == NULL || base == NULL || len == 0u) { return ZEUS_ERR_INVALID_ARG; }
    uintptr_t ubase = (uintptr_t)base;
    if (len > (size_t)(UINTPTR_MAX - ubase)) { return ZEUS_ERR_INVALID_ARG; }
    for (size_t i = 0u; i < ctx->interp_host_region_count; i++) {
        if (ctx->interp_host_regions[i].base == ubase) {
            ctx->interp_host_regions[i].len = len;
            ctx->interp_host_regions[i].writable = writable;
            return ZEUS_OK;
        }
    }
    if (ctx->interp_host_region_count >= ctx->interp_host_region_cap) {
        size_t nc = ctx->interp_host_region_cap != 0u ? ctx->interp_host_region_cap * 2u : 8u;
        ZeusInterpHostRegion *nr = (ZeusInterpHostRegion *)zeus_realloc_array(
            ctx->interp_host_regions, nc, sizeof(ZeusInterpHostRegion));
        if (nr == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
        ctx->interp_host_regions = nr;
        ctx->interp_host_region_cap = nc;
    }
    ctx->interp_host_regions[ctx->interp_host_region_count].base = ubase;
    ctx->interp_host_regions[ctx->interp_host_region_count].len = len;
    ctx->interp_host_regions[ctx->interp_host_region_count].writable = writable;
    ctx->interp_host_region_count++;
    if (ctx->has_interp) {
        ctx->interp.host_regions = ctx->interp_host_regions;
        ctx->interp.host_region_count = ctx->interp_host_region_count;
    }
    return ZEUS_OK;
}

ZeusStatus zeus_interp_allow_slice(ZeusContext *ctx, ZeusInterpSlice slice, bool writable) {
    if (ctx == NULL) { return ZEUS_ERR_INVALID_ARG; }
    if (slice.len == 0u) { return ZEUS_OK; }
    return zeus_interp_allow_host_region(ctx, slice.ptr, slice.len, writable);
}

size_t zeus_interp_host_region_mark(const ZeusContext *ctx) {
    return ctx != NULL ? ctx->interp_host_region_count : 0u;
}

void zeus_interp_host_region_pop(ZeusContext *ctx, size_t mark) {
    if (ctx == NULL || mark > ctx->interp_host_region_count) { return; }
    ctx->interp_host_region_count = mark;
    if (ctx->has_interp) {
        ctx->interp.host_region_count = mark;
    }
}

bool zeus_interp_revoke_host_region(ZeusContext *ctx, const void *base) {
    if (ctx == NULL || base == NULL || ctx->interp_host_region_count == 0u) { return false; }
    uintptr_t ubase = (uintptr_t)base;
    bool removed = false;
    size_t i = 0u;
    while (i < ctx->interp_host_region_count) {
        if (ctx->interp_host_regions[i].base == ubase) {
            ctx->interp_host_regions[i] = ctx->interp_host_regions[--ctx->interp_host_region_count];
            removed = true;
        } else {
            i++;
        }
    }
    if (removed && ctx->has_interp) {
        ctx->interp.host_regions = ctx->interp_host_regions;
        ctx->interp.host_region_count = ctx->interp_host_region_count;
    }
    return removed;
}

void zeus_interp_clear_host_regions(ZeusContext *ctx) {
    if (ctx == NULL) { return; }
    free(ctx->interp_host_regions);
    ctx->interp_host_regions = NULL;
    ctx->interp_host_region_count = 0u;
    ctx->interp_host_region_cap = 0u;
    if (ctx->has_interp) {
        ctx->interp.host_regions = NULL;
        ctx->interp.host_region_count = 0u;
    }
}

bool zeus_interp_ptr_valid(const ZeusContext *ctx, const void *ptr, size_t len, bool write) {
    if (ctx == NULL || !ctx->has_interp) { return false; }
    return zeus_interp_module_ptr_valid(&ctx->interp, ptr, len, write);
}

bool zeus_interp_read_cstr(const ZeusContext *ctx, const void *ptr, size_t max_len,
                          const char **out_str, size_t *out_len) {
    if (out_str != NULL) { *out_str = NULL; }
    if (out_len != NULL) { *out_len = 0u; }
    if (ctx == NULL || !ctx->has_interp) { return false; }
    return zeus_interp_module_read_cstr(&ctx->interp, ptr, max_len, out_str, out_len);
}

bool zeus_interp_write_bytes(ZeusContext *ctx, void *dst, const void *src, size_t len) {
    if (ctx == NULL || !ctx->has_interp) { return false; }
    return zeus_interp_module_write_bytes(&ctx->interp, dst, src, len);
}

bool zeus_interp_write_cstr(ZeusContext *ctx, void *dst, size_t dst_cap,
                           const char *src, size_t *out_written) {
    if (out_written != NULL) { *out_written = 0u; }
    if (ctx == NULL || !ctx->has_interp) { return false; }
    return zeus_interp_module_write_cstr(&ctx->interp, dst, dst_cap, src, out_written);
}

ZeusVmProgram *zeus_vm_program_from_ctx(ZeusContext *ctx) {
    if (ctx == NULL || !ctx->has_interp) { return NULL; }
    uint8_t *zbc_buf = NULL;
    size_t zbc_len = 0u;
    if (zeus_interp_save_bytecode(ctx, &zbc_buf, &zbc_len) != ZEUS_OK) {
        return NULL;
    }
    ZeusStatus st = ZEUS_OK;
    ZeusVmProgram *prog = zeus_vm_program_load_zbc(zbc_buf, zbc_len, &st);
    zeus_free_buffer(zbc_buf);
    return (st == ZEUS_OK) ? prog : NULL;
}

ZeusInterpCoro *zeus_interp_coro_new(ZeusContext *ctx, const char *fn_name,
                                   const ZeusVal *args, size_t arg_count) {
    if (ctx == NULL || fn_name == NULL || !ctx->has_interp) { return NULL; }
    ZeusInterpFn fi = zeus_interp_get_fn(ctx, fn_name);
    if (fi < 0) { return NULL; }
    return zeus_interp_vm_coro_new(ctx, &ctx->interp, (uint32_t)fi, args, arg_count);
}

ZeusInterpCoro *zeus_interp_coro_new_fn(ZeusContext *ctx, ZeusInterpFn fn,
                                      const ZeusVal *args, size_t arg_count) {
    if (ctx == NULL || !ctx->has_interp || fn < 0) { return NULL; }
    return zeus_interp_vm_coro_new(ctx, &ctx->interp, (uint32_t)fn, args, arg_count);
}

void zeus_interp_coro_free(ZeusInterpCoro *coro) { zeus_interp_vm_coro_free(coro); }
ZeusInterpCoroState zeus_interp_coro_state(const ZeusInterpCoro *coro) { return zeus_interp_vm_coro_state(coro); }
ZeusStatus zeus_interp_coro_resume(ZeusInterpCoro *coro, const ZeusVal *resume_val, ZeusVal *out_val) {
    return zeus_interp_vm_coro_resume(coro, resume_val, out_val);
}
ZeusStatus zeus_interp_yield(ZeusContext *ctx, const ZeusVal *yield_val) {
    if (ctx == NULL || !ctx->has_interp) { return ZEUS_ERR_INVALID_ARG; }
    return zeus_interp_vm_yield(&ctx->interp, yield_val);
}
void zeus_interp_coro_set_step_limit(ZeusInterpCoro *coro, uint64_t max_steps) {
    zeus_interp_vm_coro_set_step_limit(coro, max_steps);
}
uint64_t zeus_interp_coro_get_step_limit(const ZeusInterpCoro *coro) {
    return zeus_interp_vm_coro_get_step_limit(coro);
}
uint64_t zeus_interp_coro_get_steps_executed(const ZeusInterpCoro *coro) {
    return zeus_interp_vm_coro_get_steps_executed(coro);
}
void zeus_interp_coro_reset_steps(ZeusInterpCoro *coro) {
    zeus_interp_vm_coro_reset_steps(coro);
}

ZeusStatus zeus_interp_coro_snapshot(ZeusContext *ctx, ZeusInterpCoro *coro,
                                   uint8_t **out_buf, size_t *out_len) {
    if (ctx == NULL || !ctx->has_interp) { return ZEUS_ERR_INVALID_ARG; }
    return zeus_interp_vm_coro_snapshot(ctx, &ctx->interp, coro, out_buf, out_len);
}

ZeusStatus zeus_interp_coro_restore(ZeusContext *ctx, const uint8_t *buf, size_t len,
                                  ZeusInterpCoro **out_coro) {
    if (ctx == NULL || !ctx->has_interp) { return ZEUS_ERR_INVALID_ARG; }
    return zeus_interp_vm_coro_restore(ctx, &ctx->interp, buf, len, out_coro);
}
