#include "api/zeus_internal.h"
#include "core/buf.h"
#if !defined(ZEUS_INTERP_ONLY)
#include "backend/arm64/arm64_codegen.h"
#include "backend/wasm/wasm_codegen.h"
#include "backend/wasm/wasm_component.h"
#include "backend/wasm/wasm_wit.h"
#include "backend/x86_64/x86_64_codegen.h"
#include "backend/riscv64/rv64_codegen.h"
#include "emit/macho.h"
#include "emit/elf.h"
#include "emit/coff.h"
#include "link/macho_link.h"
#include "link/elf_link.h"
#include "link/pe_link.h"
#include "link/ar.h"
#endif
#include "frontend/cpp.h"
#include "frontend/lexer.h"
#include "frontend/parser.h"
#include "safec/sc_internal.h"
#include "ir/ir.h"
#if !defined(ZEUS_INTERP_ONLY)
#include "ir/ir_bc.h"
#endif
#include "opt/opt.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if !defined(ZEUS_INTERP_ONLY)
static uint64_t zeus_now_us(void) {
    struct timespec ts;
    if (timespec_get(&ts, TIME_UTC) == 0) { return 0u; }
    return (uint64_t)ts.tv_sec * UINT64_C(1000000) + (uint64_t)(ts.tv_nsec / 1000);
}

static void zeus_add_elapsed(uint64_t *slot, uint64_t t0) {
    uint64_t t1 = zeus_now_us();
    if (t1 >= t0) { *slot += (t1 - t0); }
}

static bool zeus_is_dev_null_out(const char *path) {
    if (path == NULL) { return false; }
    if (strcmp(path, "/dev/null") == 0) { return true; }
#if defined(_WIN32)
    if (strcmp(path, "NUL") == 0 || strcmp(path, "nul") == 0) { return true; }
#endif
    return false;
}
#endif

const char *zeus_version(void) {
    return ZEUS_VERSION_STRING;
}

void zeus_free_buffer(void *buf) {
    free(buf);
}

ZeusContext *zeus_new(void) {
    ZeusContext *ctx = (ZeusContext *)calloc(1u, sizeof(ZeusContext));
    if (ctx == NULL) {
        return NULL;
    }

    zeus_arena_init(&ctx->session_arena, 8u * 1024u);
    zeus_arena_init(&ctx->func_arena, 32u * 1024u);
    zeus_interner_init(&ctx->interner, &ctx->session_arena);
    zeus_diag_init(&ctx->diags, &ctx->session_arena);
#if !defined(ZEUS_INTERP_ONLY)
    zeus_jit_init(&ctx->jit);
#endif
    zeus_interp_init(&ctx->interp);

    ctx->target = zeus_target_get(ZEUS_TARGET_HOST);
    ZEUS_ASSERT(ctx->target != NULL);
    ctx->opt_level = ZEUS_OPT_O1;
    ctx->dump_flags = ZEUS_DUMP_NONE;
    ctx->opt_fuel = -1;
    /* Strict ISO C11 default: do not contract separate FP mul+add into FMA unless -ffp-contract=fast */
    ctx->target_features = ZEUS_FEAT_NO_FP_CONTRACT;

    return ctx;
}

void zeus_free(ZeusContext *ctx) {
    if (ctx == NULL) {
        return;
    }
    zeus_clear_virtual_headers(ctx);
    zeus_interp_clear_host_regions(ctx);
#if !defined(ZEUS_INTERP_ONLY)
    zeus_jit_free(&ctx->jit);
#endif
    zeus_interp_free(&ctx->interp);
    free(ctx->last_interp_src_heap);
    free(ctx->last_interp_files);
#if !defined(ZEUS_INTERP_ONLY)
    if (ctx->has_obj) {
        zeus_obj_free(&ctx->obj);
        ctx->has_obj = false;
    }
#endif
    zeus_diag_free(&ctx->diags);
    zeus_interner_free(&ctx->interner);
    zeus_arena_free(&ctx->func_arena);
    zeus_arena_free(&ctx->session_arena);
    free(ctx);
}

ZeusStatus zeus_set_target(ZeusContext *ctx, ZeusTargetKind target) {
    if (ctx == NULL) {
        return ZEUS_ERR_INVALID_ARG;
    }
    const ZeusTarget *desc = zeus_target_get(target);
    if (desc == NULL) {
        return ZEUS_ERR_INVALID_ARG;
    }
    ctx->target = desc;
    return ZEUS_OK;
}

ZeusStatus zeus_set_target_name(ZeusContext *ctx, const char *triple) {
    if (ctx == NULL || triple == NULL) {
        return ZEUS_ERR_INVALID_ARG;
    }
    ZeusTargetKind kind = ZEUS_TARGET_HOST;
    if (!zeus_target_parse_name(triple, &kind)) {
        ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
        zeus_diag_emitf(&ctx->diags, ZEUS_DIAG_ERROR, loc, "unknown target '%s'", triple);
        return ZEUS_ERR_INVALID_ARG;
    }
    return zeus_set_target(ctx, kind);
}

ZeusTargetKind zeus_get_target(const ZeusContext *ctx) {
    if (ctx == NULL || ctx->target == NULL) {
        return ZEUS_TARGET_HOST;
    }
    return ctx->target->kind;
}

const char *zeus_target_name(ZeusTargetKind target) {
    const ZeusTarget *desc = zeus_target_get(target);
    return desc != NULL ? desc->name : "unknown";
}

ZeusStatus zeus_set_opt_level(ZeusContext *ctx, ZeusOptLevel level) {
    if (ctx == NULL) {
        return ZEUS_ERR_INVALID_ARG;
    }
    if (level != ZEUS_OPT_O0 && level != ZEUS_OPT_O1 &&
        level != ZEUS_OPT_O2 && level != ZEUS_OPT_OS) {
        return ZEUS_ERR_INVALID_ARG;
    }
    ctx->opt_level = level;
    return ZEUS_OK;
}

ZeusOptLevel zeus_get_opt_level(const ZeusContext *ctx) {
    if (ctx == NULL) {
        return ZEUS_OPT_O0;
    }
    return ctx->opt_level;
}

void zeus_set_std(ZeusContext *ctx, ZeusStdVersion std_ver) {
    if (ctx == NULL) { return; }
    ctx->std_version = (std_ver == ZEUS_STD_C23) ? ZEUS_STD_C23 : ZEUS_STD_C11;
}

ZeusStdVersion zeus_get_std(const ZeusContext *ctx) {
    if (ctx == NULL) { return ZEUS_STD_C11; }
    return ctx->std_version;
}

void zeus_set_ubsan(ZeusContext *ctx, uint32_t flags) {
    if (ctx == NULL) { return; }
    /* Auto-enable ZEUS_UBSAN_ENABLE whenever any individual sanitizer check bit is requested */
    if ((flags & ~((uint32_t)ZEUS_UBSAN_NO_RECOVER)) != 0u) {
        flags |= (uint32_t)ZEUS_UBSAN_ENABLE;
    }
    ctx->ubsan_flags = flags;
}

uint32_t zeus_get_ubsan(const ZeusContext *ctx) {
    return ctx != NULL ? ctx->ubsan_flags : ZEUS_UBSAN_NONE;
}

void zeus_set_dump_flags(ZeusContext *ctx, uint32_t flags) {
    if (ctx == NULL) {
        return;
    }
    ctx->dump_flags = flags;
}

uint32_t zeus_get_dump_flags(const ZeusContext *ctx) {
    if (ctx == NULL) {
        return ZEUS_DUMP_NONE;
    }
    return ctx->dump_flags;
}

void zeus_set_opt_fuel(ZeusContext *ctx, int64_t fuel) {
    if (ctx != NULL) {
        ctx->opt_fuel = fuel;
    }
}

ZeusStatus zeus_set_disable_passes(ZeusContext *ctx, const char *pass_list) {
    if (ctx == NULL) {
        return ZEUS_ERR_INVALID_ARG;
    }
    if (pass_list == NULL || pass_list[0] == '\0') {
        ctx->opt_disable_passes = NULL;
        return ZEUS_OK;
    }
    if (ctx->opt_disable_passes != NULL && ctx->opt_disable_passes[0] != '\0') {
        size_t a = strlen(ctx->opt_disable_passes);
        size_t b = strlen(pass_list);
        char *joined = (char *)zeus_arena_alloc_aligned(&ctx->session_arena, a + b + 2u, 1u);
        if (joined == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
        memcpy(joined, ctx->opt_disable_passes, a);
        joined[a] = ',';
        memcpy(joined + a + 1u, pass_list, b + 1u);
        ctx->opt_disable_passes = joined;
        return ZEUS_OK;
    }
    char *copy = zeus_arena_strdup(&ctx->session_arena, pass_list);
    if (copy == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
    ctx->opt_disable_passes = copy;
    return ZEUS_OK;
}

ZeusStatus zeus_set_dump_ir_after(ZeusContext *ctx, const char *pass_name) {
    if (ctx == NULL) {
        return ZEUS_ERR_INVALID_ARG;
    }
    if (pass_name == NULL || pass_name[0] == '\0') {
        ctx->opt_dump_ir_after = NULL;
        return ZEUS_OK;
    }
    char *copy = zeus_arena_strdup(&ctx->session_arena, pass_name);
    if (copy == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
    ctx->opt_dump_ir_after = copy;
    return ZEUS_OK;
}

void zeus_set_opt_notes(ZeusContext *ctx, bool enable) {
    if (ctx != NULL) {
        ctx->opt_notes = enable;
    }
}

bool zeus_get_opt_notes(const ZeusContext *ctx) {
    return ctx != NULL ? ctx->opt_notes : false;
}

static void build_opt_config(const ZeusContext *ctx, ZeusOptConfig *out) {
    memset(out, 0, sizeof(*out));
    out->fuel = ctx != NULL ? ctx->opt_fuel : -1;
    out->disable_list = ctx != NULL ? ctx->opt_disable_passes : NULL;
    out->dump_after = ctx != NULL ? ctx->opt_dump_ir_after : NULL;
    out->opt_notes = ctx != NULL ? ctx->opt_notes : false;
    out->dump_out = stderr;
}

void zeus_set_debug_info(ZeusContext *ctx, bool enable) {
    if (ctx != NULL) {
        ctx->emit_debug_info = enable;
    }
}

bool zeus_get_debug_info(const ZeusContext *ctx) {
    return ctx != NULL ? ctx->emit_debug_info : false;
}

void zeus_set_lto(ZeusContext *ctx, bool enable) {
    if (ctx != NULL) {
        ctx->lto_enabled = enable;
    }
}

bool zeus_get_lto(const ZeusContext *ctx) {
    return ctx != NULL ? ctx->lto_enabled : false;
}

void zeus_set_instrument_functions(ZeusContext *ctx, bool enable) {
    if (ctx != NULL) {
        ctx->instrument_functions = enable;
    }
}

bool zeus_get_instrument_functions(const ZeusContext *ctx) {
    return ctx != NULL ? ctx->instrument_functions : false;
}

void zeus_set_visibility(ZeusContext *ctx, ZeusVisibility vis) {
    if (ctx != NULL) {
        ctx->default_vis = (vis == ZEUS_VIS_HIDDEN) ? ZEUS_VIS_HIDDEN : ZEUS_VIS_DEFAULT;
    }
}

ZeusVisibility zeus_get_visibility(const ZeusContext *ctx) {
    return ctx != NULL ? ctx->default_vis : ZEUS_VIS_DEFAULT;
}

#if !defined(ZEUS_INTERP_ONLY)
static void apply_default_vis_ir(const ZeusContext *ctx, ZeusIrModule *ir) {
    if (ctx == NULL || ctx->default_vis != ZEUS_VIS_HIDDEN || ir == NULL) { return; }
    for (ZeusIrFunc *fn = ir->funcs; fn != NULL; fn = fn->next) {
        if (fn->is_defined && !fn->is_static && fn->visibility == 0u) {
            fn->visibility = 2u;
        }
    }
    for (ZeusIrData *d = ir->globals; d != NULL; d = d->next) {
        if (d->is_defined && !d->is_static && d->visibility == 0u) {
            d->visibility = 2u;
        }
    }
}

static void apply_default_vis_obj(const ZeusContext *ctx, ZeusObjImage *obj) {
    if (ctx == NULL || ctx->default_vis != ZEUS_VIS_HIDDEN || obj == NULL) { return; }
    for (uint32_t i = 0u; i < obj->sym_count; i++) {
        ZeusObjSym *s = &obj->syms[i];
        if (s->is_defined && s->is_global && !s->vis_explicit) {
            s->is_hidden = true;
        }
    }
}
#endif

void zeus_set_target_features(ZeusContext *ctx, uint32_t features) {
    if (ctx != NULL) {
        ctx->target_features = features;
    }
}

uint32_t zeus_get_target_features(const ZeusContext *ctx) {
    return ctx != NULL ? ctx->target_features : 0u;
}

ZeusStatus zeus_set_wasm_wit_path(ZeusContext *ctx, const char *wit_path) {
    if (ctx == NULL) { return ZEUS_ERR_INVALID_ARG; }
    if (wit_path == NULL || wit_path[0] == '\0') {
        ctx->wasm_wit_path = NULL;
        return ZEUS_OK;
    }
    ctx->wasm_wit_path = zeus_arena_strdup(&ctx->session_arena, wit_path);
    return ctx->wasm_wit_path != NULL ? ZEUS_OK : ZEUS_ERR_OUT_OF_MEMORY;
}

#if !defined(ZEUS_INTERP_ONLY)
static bool run_wasm_codegen_ctx(ZeusContext *ctx, const ZeusIrModule *ir) {
    if (!zeus_wasm_codegen(ir, &ctx->diags, &ctx->obj)) {
        return false;
    }
    if ((ctx->target_features & ZEUS_FEAT_WASM_COMPONENT) != 0u) {
        if (ctx->target->arch != ZEUS_ARCH_WASM32) {
            ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
            zeus_diag_emit(&ctx->diags, ZEUS_DIAG_ERROR, loc,
                          "WASM Component Model requires --target=wasm32");
            return false;
        }
        ZeusWitDoc wit_doc;
        const ZeusWitDoc *wit_ptr = NULL;
        ZeusArena wit_arena;
        zeus_arena_init(&wit_arena, 4096u);
        if (ctx->wasm_wit_path != NULL) {
            uint8_t *wdata = NULL;
            size_t wlen = 0u;
            ZeusReadFileStatus rst = zeus_read_regular_file_limited(
                ctx->wasm_wit_path, false, 0u, 4u * 1024u * 1024u, false, &wdata, &wlen);
            if (rst != ZEUS_READ_FILE_OK || wdata == NULL) {
                ZeusSourceLoc loc = {ctx->wasm_wit_path, 0u, 0u, 0u, 0u};
                zeus_diag_emitf(&ctx->diags, ZEUS_DIAG_ERROR, loc,
                               "cannot read WIT file '%s'", ctx->wasm_wit_path);
                zeus_arena_free(&wit_arena);
                return false;
            }
            bool pok = zeus_wit_parse(&wit_arena, ctx->wasm_wit_path, (const char *)wdata, wlen,
                                     &wit_doc, &ctx->diags);
            free(wdata);
            if (!pok) {
                zeus_arena_free(&wit_arena);
                return false;
            }
            wit_ptr = &wit_doc;
        }
        ZeusBuf comp;
        zeus_buf_init(&comp);
        bool wok = zeus_wasm_wrap_component(ctx->obj.text.data, ctx->obj.text.len,
                                           wit_ptr, &comp, &ctx->diags);
        zeus_arena_free(&wit_arena);
        if (!wok) {
            zeus_buf_free(&comp);
            return false;
        }
        zeus_buf_free(&ctx->obj.text);
        ctx->obj.text = comp;
    }
    return true;
}
#endif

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

void zeus_set_syntax_only(ZeusContext *ctx, bool enable) {
    if (ctx != NULL) {
        ctx->syntax_only = enable;
    }
}

bool zeus_get_syntax_only(const ZeusContext *ctx) {
    return ctx != NULL ? ctx->syntax_only : false;
}

ZeusStatus zeus_add_safec_types_path(ZeusContext *ctx, const char *path) {
    if (ctx == NULL || path == NULL || path[0] == '\0') {
        return ZEUS_ERR_INVALID_ARG;
    }
    ZeusIncludePath *node = ZEUS_ARENA_NEW(&ctx->session_arena, ZeusIncludePath);
    if (node == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
    node->path = zeus_arena_strdup(&ctx->session_arena, path);
    if (node->path == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
    if (ctx->safec_types_tail == NULL) {
        ctx->safec_types_head = node;
        ctx->safec_types_tail = node;
    } else {
        ctx->safec_types_tail->next = node;
        ctx->safec_types_tail = node;
    }
    return ZEUS_OK;
}

ZeusStatus zeus_add_safec_contracts_string(ZeusContext *ctx, const char *name,
                                         const char *src, size_t len) {
    if (ctx == NULL || src == NULL) {
        return ZEUS_ERR_INVALID_ARG;
    }
    const char *fname = (name != NULL && name[0] != '\0')
                            ? zeus_arena_strdup(&ctx->session_arena, name)
                            : "<safec-contracts>";
    if (!zeus_safec_parse_contracts_text(&ctx->safec_contracts, &ctx->session_arena,
                                         &ctx->interner, &ctx->diags, fname, src, len)) {
        return ZEUS_ERR_COMPILE;
    }
    return ZEUS_OK;
}

ZeusStatus zeus_add_safec_contracts_file(ZeusContext *ctx, const char *path) {
    if (ctx == NULL || path == NULL || path[0] == '\0') {
        return ZEUS_ERR_INVALID_ARG;
    }
    uint8_t *buf = NULL;
    size_t len = 0u;
    ZeusReadFileStatus rs = zeus_read_regular_file_limited(
        path, false, 0u, 16u * 1024u * 1024u, false, &buf, &len);
    if (rs != ZEUS_READ_FILE_OK || buf == NULL) {
        ZeusSourceLoc loc = {path, 0u, 0u, 0u, 0u};
        zeus_diag_emitf(&ctx->diags, ZEUS_DIAG_ERROR, loc,
                        "cannot open Safe C contract file '%s'", path);
        return ZEUS_ERR_IO;
    }
    ZeusStatus st = zeus_add_safec_contracts_string(ctx, path, (const char *)buf, len);
    free(buf);
    return st;
}

void zeus_set_diag_cb(ZeusContext *ctx, ZeusDiagFn cb, void *userdata) {
    if (ctx == NULL) {
        return;
    }
    zeus_diag_set_cb(&ctx->diags, cb, userdata);
}

void zeus_set_color_mode(ZeusContext *ctx, ZeusColorMode mode) {
    if (ctx != NULL) {
        ctx->diags.color_mode = mode;
    }
}

void zeus_set_error_limit(ZeusContext *ctx, size_t max_errors) {
    if (ctx != NULL) {
        zeus_diag_set_error_limit(&ctx->diags, max_errors);
    }
}

size_t zeus_get_error_limit(const ZeusContext *ctx) {
    return ctx != NULL ? ctx->diags.max_errors : (size_t)ZEUS_MAX_DIAG_ERRORS;
}

void zeus_set_track_deps(ZeusContext *ctx, bool enable) {
    if (ctx != NULL) {
        ctx->track_deps = enable;
    }
}

void zeus_set_warn_flags(ZeusContext *ctx, uint32_t warn_flags) {
    if (ctx != NULL) {
        ctx->diags.warn_flags = warn_flags;
    }
}

uint32_t zeus_get_warn_flags(const ZeusContext *ctx) {
    return ctx != NULL ? ctx->diags.warn_flags : ZEUS_WARN_NONE;
}

static uint32_t warn_name_to_bits(const char *name) {
    if (strcmp(name, "all") == 0) { return ZEUS_WARN_ALL; }
    if (strcmp(name, "extra") == 0) { return ZEUS_WARN_EXTRA; }
    if (strcmp(name, "error") == 0) { return ZEUS_WARN_ERROR; }
    if (strcmp(name, "unused-variable") == 0) { return ZEUS_WARN_UNUSED_VAR; }
    if (strcmp(name, "unused-parameter") == 0) { return ZEUS_WARN_UNUSED_PARAM; }
    if (strcmp(name, "unused") == 0) { return ZEUS_WARN_UNUSED_VAR | ZEUS_WARN_UNUSED_PARAM; }
    if (strcmp(name, "uninitialized") == 0) { return ZEUS_WARN_UNINIT; }
    if (strcmp(name, "shadow") == 0) { return ZEUS_WARN_SHADOW; }
    if (strcmp(name, "format") == 0 || strcmp(name, "format=2") == 0) { return ZEUS_WARN_FORMAT; }
    if (strcmp(name, "return-type") == 0) { return ZEUS_WARN_RETURN_TYPE; }
    if (strcmp(name, "sign-compare") == 0) { return ZEUS_WARN_SIGN_COMPARE; }
    if (strcmp(name, "conversion") == 0 || strcmp(name, "sign-conversion") == 0) {
        return ZEUS_WARN_CONVERSION;
    }
    if (strcmp(name, "excess-initializers") == 0) { return ZEUS_WARN_EXCESS_INIT; }
    if (strcmp(name, "safec-always-trap") == 0) { return ZEUS_WARN_SAFEC_ALWAYS_TRAP; }
    if (strcmp(name, "missing-prototypes") == 0) { return ZEUS_WARN_MISSING_PROTOTYPES; }
    if (strcmp(name, "strict-prototypes") == 0) { return ZEUS_WARN_STRICT_PROTOTYPES; }
    if (strcmp(name, "undef") == 0) { return ZEUS_WARN_UNDEF; }
    if (strcmp(name, "cast-qual") == 0) { return ZEUS_WARN_CAST_QUAL; }
    if (strcmp(name, "redundant-cast") == 0) { return ZEUS_WARN_REDUNDANT_CAST; }
    if (strcmp(name, "unused-function") == 0) { return ZEUS_WARN_UNUSED_FUNCTION; }
    if (strcmp(name, "duplicated-branches") == 0) { return ZEUS_WARN_DUPLICATED_BRANCHES; }
    if (strcmp(name, "unused-result") == 0) { return ZEUS_WARN_UNUSED_RESULT; }
    return 0u;
}

bool zeus_parse_warn_flag(ZeusContext *ctx, const char *flag) {
    if (ctx == NULL || flag == NULL || flag[0] == '\0') { return false; }
    if (strcmp(flag, "-w") == 0) {
        ctx->diags.warn_flags |= ZEUS_WARN_SUPPRESS_ALL;
        return true;
    }
    if (strncmp(flag, "-W", 2u) != 0) { return false; }
    const char *name = flag + 2;
    bool neg = false;
    if (strncmp(name, "no-", 3u) == 0) {
        neg = true;
        name += 3;
    }
    if (strncmp(name, "error=", 6u) == 0) {
        /* -Werror=<specific> / -Wno-error=<specific>: promote/demote ONLY that warning */
        uint32_t sbits = warn_name_to_bits(name + 6);
        if (sbits != 0u && sbits != ZEUS_WARN_ERROR) {
            if (neg) {
                ctx->diags.warn_error_flags &= ~sbits;
            } else {
                ctx->diags.warn_flags |= sbits;
                ctx->diags.warn_disabled_flags &= ~sbits;
                ctx->diags.warn_error_flags |= sbits;
            }
        }
        return true;
    }
    uint32_t bits = warn_name_to_bits(name);
    if (bits == 0u) {
        return false;
    }
    if (neg) {
        ctx->diags.warn_flags &= ~bits;
        ctx->diags.warn_disabled_flags |= bits;
        if (bits == ZEUS_WARN_ERROR) {
            ctx->diags.warn_error_flags = 0u;
        }
    } else {
        ctx->diags.warn_flags |= bits;
        ctx->diags.warn_disabled_flags &= ~bits;
    }
    return true;
}

void zeus_print_diag(const ZeusContext *ctx, const ZeusDiag *diag, void *file_stream) {
    if (diag == NULL || file_stream == NULL) { return; }
    zeus_diag_print_ex(diag, ctx != NULL ? &ctx->diags : NULL, (FILE *)file_stream);
}

size_t zeus_format_diags(const ZeusContext *ctx, char *buf, size_t cap) {
    return zeus_diag_list_format_text(ctx != NULL ? &ctx->diags : NULL, buf, cap);
}

size_t zeus_format_diags_json(const ZeusContext *ctx, char *buf, size_t cap) {
    return zeus_diag_list_format_json(ctx != NULL ? &ctx->diags : NULL, buf, cap);
}

size_t zeus_diag_count(const ZeusContext *ctx) {
    return ctx != NULL ? ctx->diags.count : 0u;
}

size_t zeus_error_count(const ZeusContext *ctx) {
    return ctx != NULL ? ctx->diags.error_count : 0u;
}

const ZeusDiag *zeus_diag_get(const ZeusContext *ctx, size_t index) {
    if (ctx == NULL || index >= ctx->diags.count) {
        return NULL;
    }
    return &ctx->diags.items[index];
}

void zeus_clear_diags(ZeusContext *ctx) {
    if (ctx == NULL) { return; }
    ctx->diags.count = 0u;
    ctx->diags.error_count = 0u;
    ctx->diags.limit_exceeded = false;
}

ZeusStatus zeus_add_include_path(ZeusContext *ctx, const char *path) {
    if (ctx == NULL || path == NULL || path[0] == '\0') {
        return ZEUS_ERR_INVALID_ARG;
    }
    ZeusIncludePath *node = ZEUS_ARENA_NEW(&ctx->session_arena, ZeusIncludePath);
    if (node == NULL) {
        return ZEUS_ERR_OUT_OF_MEMORY;
    }
    node->path = zeus_arena_strdup(&ctx->session_arena, path);
    if (node->path == NULL) {
        return ZEUS_ERR_OUT_OF_MEMORY;
    }
    if (ctx->include_tail == NULL) {
        ctx->include_head = node;
        ctx->include_tail = node;
    } else {
        ctx->include_tail->next = node;
        ctx->include_tail = node;
    }
    return ZEUS_OK;
}

ZeusStatus zeus_add_system_include_path(ZeusContext *ctx, const char *path) {
    if (ctx == NULL || path == NULL || path[0] == '\0') {
        return ZEUS_ERR_INVALID_ARG;
    }
    ZeusIncludePath *node = ZEUS_ARENA_NEW(&ctx->session_arena, ZeusIncludePath);
    if (node == NULL) {
        return ZEUS_ERR_OUT_OF_MEMORY;
    }
    node->path = zeus_arena_strdup(&ctx->session_arena, path);
    if (node->path == NULL) {
        return ZEUS_ERR_OUT_OF_MEMORY;
    }
    if (ctx->sys_include_tail == NULL) {
        ctx->sys_include_head = node;
        ctx->sys_include_tail = node;
    } else {
        ctx->sys_include_tail->next = node;
        ctx->sys_include_tail = node;
    }
    zeus_diag_add_system_dir(&ctx->diags, node->path);
    return ZEUS_OK;
}

static bool is_system_framework_dir_api(const char *dir) {
    if (dir == NULL) { return false; }
    return strstr(dir, "/System/Library/Frameworks") != NULL ||
           strstr(dir, "/System/Library/SubFrameworks") != NULL ||
           strstr(dir, "/Library/Frameworks") != NULL ||
           strstr(dir, ".sdk/") != NULL ||
           strstr(dir, "/SDKs/") != NULL;
}

ZeusStatus zeus_add_framework_path(ZeusContext *ctx, const char *dir) {
    if (ctx == NULL || dir == NULL || dir[0] == '\0') {
        return ZEUS_ERR_INVALID_ARG;
    }
    ZeusIncludePath *node = ZEUS_ARENA_NEW(&ctx->session_arena, ZeusIncludePath);
    if (node == NULL) {
        return ZEUS_ERR_OUT_OF_MEMORY;
    }
    node->path = zeus_arena_strdup(&ctx->session_arena, dir);
    if (node->path == NULL) {
        return ZEUS_ERR_OUT_OF_MEMORY;
    }
    /* On include_head, is_system=true marks a user (-F) framework search directory. */
    node->is_system = true;
    if (ctx->include_tail == NULL) {
        ctx->include_head = node;
        ctx->include_tail = node;
    } else {
        ctx->include_tail->next = node;
        ctx->include_tail = node;
    }
    if (is_system_framework_dir_api(node->path)) {
        zeus_diag_add_system_dir(&ctx->diags, node->path);
    }
    return ZEUS_OK;
}

ZeusStatus zeus_add_system_framework_path(ZeusContext *ctx, const char *dir) {
    if (ctx == NULL || dir == NULL || dir[0] == '\0') {
        return ZEUS_ERR_INVALID_ARG;
    }
    ZeusIncludePath *node = ZEUS_ARENA_NEW(&ctx->session_arena, ZeusIncludePath);
    if (node == NULL) {
        return ZEUS_ERR_OUT_OF_MEMORY;
    }
    node->path = zeus_arena_strdup(&ctx->session_arena, dir);
    if (node->path == NULL) {
        return ZEUS_ERR_OUT_OF_MEMORY;
    }
    /* On sys_include_head, is_system=true marks a system (-iframework / SDK) framework directory. */
    node->is_system = true;
    if (ctx->sys_include_tail == NULL) {
        ctx->sys_include_head = node;
        ctx->sys_include_tail = node;
    } else {
        ctx->sys_include_tail->next = node;
        ctx->sys_include_tail = node;
    }
    zeus_diag_add_system_dir(&ctx->diags, node->path);
    return ZEUS_OK;
}

ZeusStatus zeus_add_lib_path(ZeusContext *ctx, const char *path) {
    if (ctx == NULL || path == NULL || path[0] == '\0') {
        return ZEUS_ERR_INVALID_ARG;
    }
    ZeusIncludePath *node = ZEUS_ARENA_NEW(&ctx->session_arena, ZeusIncludePath);
    if (node == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
    node->path = zeus_arena_strdup(&ctx->session_arena, path);
    if (node->path == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
    if (ctx->lib_path_tail == NULL) {
        ctx->lib_path_head = node;
        ctx->lib_path_tail = node;
    } else {
        ctx->lib_path_tail->next = node;
        ctx->lib_path_tail = node;
    }
    return ZEUS_OK;
}

ZeusStatus zeus_add_rpath(ZeusContext *ctx, const char *rpath) {
    if (ctx == NULL || rpath == NULL || rpath[0] == '\0') {
        return ZEUS_ERR_INVALID_ARG;
    }
    ZeusIncludePath *node = ZEUS_ARENA_NEW(&ctx->session_arena, ZeusIncludePath);
    if (node == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
    node->path = zeus_arena_strdup(&ctx->session_arena, rpath);
    if (node->path == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
    if (ctx->rpath_tail == NULL) {
        ctx->rpath_head = node;
        ctx->rpath_tail = node;
    } else {
        ctx->rpath_tail->next = node;
        ctx->rpath_tail = node;
    }
    return ZEUS_OK;
}

ZeusStatus zeus_set_install_name(ZeusContext *ctx, const char *install_name) {
    if (ctx == NULL) { return ZEUS_ERR_INVALID_ARG; }
    if (install_name == NULL || install_name[0] == '\0') {
        ctx->install_name = NULL;
        return ZEUS_OK;
    }
    ctx->install_name = zeus_arena_strdup(&ctx->session_arena, install_name);
    return ctx->install_name != NULL ? ZEUS_OK : ZEUS_ERR_OUT_OF_MEMORY;
}

ZeusStatus zeus_set_out_implib(ZeusContext *ctx, const char *implib_path) {
    if (ctx == NULL) { return ZEUS_ERR_INVALID_ARG; }
    if (implib_path == NULL || implib_path[0] == '\0') {
        ctx->out_implib = NULL;
        return ZEUS_OK;
    }
    ctx->out_implib = zeus_arena_strdup(&ctx->session_arena, implib_path);
    return ctx->out_implib != NULL ? ZEUS_OK : ZEUS_ERR_OUT_OF_MEMORY;
}

ZeusStatus zeus_set_sysroot_dir(ZeusContext *ctx, const char *sysroot_dir) {
    if (ctx == NULL) { return ZEUS_ERR_INVALID_ARG; }
    if (sysroot_dir == NULL || sysroot_dir[0] == '\0') {
        ctx->sysroot_dir = NULL;
        return ZEUS_OK;
    }
    ctx->sysroot_dir = zeus_arena_strdup(&ctx->session_arena, sysroot_dir);
    return ctx->sysroot_dir != NULL ? ZEUS_OK : ZEUS_ERR_OUT_OF_MEMORY;
}

ZeusStatus zeus_set_entitlements(ZeusContext *ctx, const char *xml, size_t len) {
    if (ctx == NULL) { return ZEUS_ERR_INVALID_ARG; }
    if (xml == NULL || len == 0u) {
        ctx->entitlements_xml = NULL;
        ctx->entitlements_len = 0u;
        return ZEUS_OK;
    }
    char *copy = (char *)zeus_arena_alloc(&ctx->session_arena, len + 1u);
    if (copy == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
    memcpy(copy, xml, len);
    copy[len] = '\0';
    ctx->entitlements_xml = copy;
    ctx->entitlements_len = len;
    return ZEUS_OK;
}

void zeus_set_timings_enabled(ZeusContext *ctx, bool enable) {
    if (ctx != NULL) { ctx->timings_enabled = enable; }
}

bool zeus_get_timings_enabled(const ZeusContext *ctx) {
    return ctx != NULL ? ctx->timings_enabled : false;
}

void zeus_get_timings(const ZeusContext *ctx, ZeusTimings *out) {
    if (out == NULL) { return; }
    if (ctx == NULL) {
        memset(out, 0, sizeof(*out));
        return;
    }
    *out = ctx->timings;
}

void zeus_reset_timings(ZeusContext *ctx) {
    if (ctx != NULL) { memset(&ctx->timings, 0, sizeof(ctx->timings)); }
}

ZeusStatus zeus_add_force_include(ZeusContext *ctx, const char *path) {
    if (ctx == NULL || path == NULL || path[0] == '\0') {
        return ZEUS_ERR_INVALID_ARG;
    }
    ZeusIncludePath *node = ZEUS_ARENA_NEW(&ctx->session_arena, ZeusIncludePath);
    if (node == NULL) {
        return ZEUS_ERR_OUT_OF_MEMORY;
    }
    node->path = zeus_arena_strdup(&ctx->session_arena, path);
    if (node->path == NULL) {
        return ZEUS_ERR_OUT_OF_MEMORY;
    }
    if (ctx->force_inc_tail == NULL) {
        ctx->force_inc_head = node;
        ctx->force_inc_tail = node;
    } else {
        ctx->force_inc_tail->next = node;
        ctx->force_inc_tail = node;
    }
    return ZEUS_OK;
}

static void ctx_record_dep_cb(const char *path, bool is_system, void *userdata) {
    ZeusContext *ctx = (ZeusContext *)userdata;
    if (ctx == NULL || path == NULL || path[0] == '\0') { return; }
    for (const ZeusIncludePath *p = ctx->dep_head; p != NULL; p = p->next) {
        if (strcmp(p->path, path) == 0) { return; }
    }
    ZeusIncludePath *node = ZEUS_ARENA_NEW(&ctx->session_arena, ZeusIncludePath);
    if (node == NULL) { return; }
    node->path = zeus_arena_strdup(&ctx->session_arena, path);
    if (node->path == NULL) { return; }
    node->is_system = is_system;
    if (ctx->dep_tail == NULL) {
        ctx->dep_head = node;
        ctx->dep_tail = node;
    } else {
        ctx->dep_tail->next = node;
        ctx->dep_tail = node;
    }
}

ZeusStatus zeus_add_virtual_header(ZeusContext *ctx, const char *name, const char *src, size_t len) {
    if (ctx == NULL || name == NULL || name[0] == '\0' || (src == NULL && len > 0u)) {
        return ZEUS_ERR_INVALID_ARG;
    }
    size_t nlen = strlen(name);
    char *src_copy = (char *)malloc(len + 1u);
    if (src_copy == NULL) {
        return ZEUS_ERR_OUT_OF_MEMORY;
    }
    if (len > 0u) {
        memcpy(src_copy, src, len);
    }
    src_copy[len] = '\0';

    /* Replace existing virtual header with the same name (supports clean hot-reload) */
    for (ZeusVirtualHeader *vh = ctx->virt_hdr_head; vh != NULL; vh = vh->next) {
        if (strcmp(vh->name, name) == 0) {
            free(vh->src);
            vh->src = src_copy;
            vh->len = len;
            return ZEUS_OK;
        }
    }

    char *name_copy = (char *)malloc(nlen + 1u);
    ZeusVirtualHeader *node = (ZeusVirtualHeader *)calloc(1u, sizeof(ZeusVirtualHeader));
    if (name_copy == NULL || node == NULL) {
        free(src_copy);
        free(name_copy);
        free(node);
        return ZEUS_ERR_OUT_OF_MEMORY;
    }
    memcpy(name_copy, name, nlen + 1u);
    node->name = name_copy;
    node->src = src_copy;
    node->len = len;
    if (ctx->virt_hdr_tail == NULL) {
        ctx->virt_hdr_head = node;
        ctx->virt_hdr_tail = node;
    } else {
        ctx->virt_hdr_tail->next = node;
        ctx->virt_hdr_tail = node;
    }
    return ZEUS_OK;
}

void zeus_clear_virtual_headers(ZeusContext *ctx) {
    if (ctx == NULL) {
        return;
    }
    ZeusVirtualHeader *vh = ctx->virt_hdr_head;
    while (vh != NULL) {
        ZeusVirtualHeader *next = vh->next;
        free(vh->name);
        free(vh->src);
        free(vh);
        vh = next;
    }
    ctx->virt_hdr_head = NULL;
    ctx->virt_hdr_tail = NULL;
}

static void build_cpp_options(ZeusContext *ctx, ZeusArena *cpp_arena, ZeusCppOptions *out) {
    memset(out, 0, sizeof(*out));
    bool safec_on = (ctx->safec_flags & ZEUS_SAFEC_ENABLE) != 0u;
    bool no_fs_inc = (ctx->sandbox_flags & ZEUS_SANDBOX_NO_FS_INCLUDES) != 0u;
    out->safec_mode = safec_on;
    out->c23_mode = (ctx->std_version == ZEUS_STD_C23);
    out->no_fs_includes = no_fs_inc;
    ctx->diags.no_fs_read =
        (ctx->sandbox_flags & (ZEUS_SANDBOX_NO_IO | ZEUS_SANDBOX_NO_FS_INCLUDES)) != 0u;
    out->target_features = ctx->target_features;

    size_t vh_count = 0u;
    for (const ZeusVirtualHeader *vh = ctx->virt_hdr_head; vh != NULL; vh = vh->next) { vh_count++; }
    if (vh_count > 0u) {
        ZeusCppVirtualHeader *vh_arr = ZEUS_ARENA_NEW_ARRAY(cpp_arena, ZeusCppVirtualHeader, vh_count);
        size_t vi = 0u;
        for (const ZeusVirtualHeader *vh = ctx->virt_hdr_head; vh != NULL; vh = vh->next) {
            vh_arr[vi].name = vh->name;
            vh_arr[vi].src = vh->src;
            vh_arr[vi].len = vh->len;
            vi++;
        }
        out->virtual_headers = vh_arr;
        out->virtual_header_count = vh_count;
    }

    if (!no_fs_inc) {
        size_t user_count = 0u;
        size_t inc_count = 0u;
        size_t user_fw_count = 0u;
        size_t fw_count = 0u;
        for (const ZeusIncludePath *p = ctx->include_head; p != NULL; p = p->next) {
            if (p->is_system) { user_fw_count++; fw_count++; }
            else { user_count++; inc_count++; }
        }
        if (safec_on) {
            for (const ZeusIncludePath *p = ctx->safec_types_head; p != NULL; p = p->next) { inc_count++; }
        }
        for (const ZeusIncludePath *p = ctx->sys_include_head; p != NULL; p = p->next) {
            if (p->is_system) { fw_count++; }
            else { inc_count++; }
        }
        if (inc_count > 0u) {
            const char **inc_arr = ZEUS_ARENA_NEW_ARRAY(cpp_arena, const char *, inc_count);
            size_t i = 0u;
            for (const ZeusIncludePath *p = ctx->include_head; p != NULL; p = p->next) {
                if (!p->is_system) { inc_arr[i++] = p->path; }
            }
            if (safec_on) {
                for (const ZeusIncludePath *p = ctx->safec_types_head; p != NULL; p = p->next) { inc_arr[i++] = p->path; }
            }
            for (const ZeusIncludePath *p = ctx->sys_include_head; p != NULL; p = p->next) {
                if (!p->is_system) { inc_arr[i++] = p->path; }
            }
            out->include_paths = inc_arr;
            out->include_path_count = inc_count;
            out->user_include_count = user_count;
        }
        if (fw_count > 0u) {
            const char **fw_arr = ZEUS_ARENA_NEW_ARRAY(cpp_arena, const char *, fw_count);
            size_t i = 0u;
            for (const ZeusIncludePath *p = ctx->include_head; p != NULL; p = p->next) {
                if (p->is_system) { fw_arr[i++] = p->path; }
            }
            for (const ZeusIncludePath *p = ctx->sys_include_head; p != NULL; p = p->next) {
                if (p->is_system) { fw_arr[i++] = p->path; }
            }
            out->framework_paths = fw_arr;
            out->framework_path_count = fw_count;
            out->user_framework_count = user_fw_count;
        }
    }
    size_t def_count = 0u;
    for (const ZeusMacroDef *m = ctx->macro_head; m != NULL; m = m->next) { def_count++; }
    if (def_count > 0u) {
        ZeusCppDefine *def_arr = ZEUS_ARENA_NEW_ARRAY(cpp_arena, ZeusCppDefine, def_count);
        size_t i = 0u;
        for (const ZeusMacroDef *m = ctx->macro_head; m != NULL; m = m->next) {
            def_arr[i].name = m->name.ptr;
            def_arr[i].value = m->value;
            i++;
        }
        out->defines = def_arr;
        out->define_count = def_count;
    }
    size_t fi_count = safec_on ? 1u : 0u;
    for (const ZeusIncludePath *p = ctx->force_inc_head; p != NULL; p = p->next) { fi_count++; }
    if (fi_count > 0u) {
        const char **fi_arr = ZEUS_ARENA_NEW_ARRAY(cpp_arena, const char *, fi_count);
        size_t i = 0u;
        if (safec_on) {
#if defined(ZEUS_BUILTIN_INCLUDE_DIR)
            fi_arr[i++] = no_fs_inc ? "<builtin>/safec.h"
                                    : ZEUS_BUILTIN_INCLUDE_DIR "/safec.h";
#else
            (void)no_fs_inc;
            fi_arr[i++] = "<builtin>/safec.h";
#endif
        }
        for (const ZeusIncludePath *p = ctx->force_inc_head; p != NULL; p = p->next) { fi_arr[i++] = p->path; }
        out->force_includes = fi_arr;
        out->force_include_count = fi_count;
    }
    out->on_include_cb = ctx->track_deps ? ctx_record_dep_cb : NULL;
    out->on_include_ud = ctx;
}

ZeusStatus zeus_define_macro(ZeusContext *ctx, const char *name, const char *value) {
    if (ctx == NULL || name == NULL || name[0] == '\0') {
        return ZEUS_ERR_INVALID_ARG;
    }
    ZeusStr interned = zeus_intern(&ctx->interner, name);
    if (interned.ptr == NULL) {
        return ZEUS_ERR_OUT_OF_MEMORY;
    }
    ZeusMacroDef *node = ZEUS_ARENA_NEW(&ctx->session_arena, ZeusMacroDef);
    if (node == NULL) {
        return ZEUS_ERR_OUT_OF_MEMORY;
    }
    node->name = interned;
    node->value = zeus_arena_strdup(&ctx->session_arena, value != NULL ? value : "1");
    if (node->value == NULL) {
        return ZEUS_ERR_OUT_OF_MEMORY;
    }
    if (ctx->macro_tail == NULL) {
        ctx->macro_head = node;
        ctx->macro_tail = node;
    } else {
        ctx->macro_tail->next = node;
        ctx->macro_tail = node;
    }
    return ZEUS_OK;
}

ZeusStatus zeus_undef_macro(ZeusContext *ctx, const char *name) {
    if (ctx == NULL || name == NULL || name[0] == '\0') {
        return ZEUS_ERR_INVALID_ARG;
    }
    ZeusStr interned = zeus_intern(&ctx->interner, name);
    if (interned.ptr == NULL) {
        return ZEUS_ERR_OUT_OF_MEMORY;
    }
    ZeusMacroDef *node = ZEUS_ARENA_NEW(&ctx->session_arena, ZeusMacroDef);
    if (node == NULL) {
        return ZEUS_ERR_OUT_OF_MEMORY;
    }
    node->name = interned;
    node->value = NULL;
    if (ctx->macro_tail == NULL) {
        ctx->macro_head = node;
        ctx->macro_tail = node;
    } else {
        ctx->macro_tail->next = node;
        ctx->macro_tail = node;
    }
    return ZEUS_OK;
}

ZeusStatus zeus_add_symbol(ZeusContext *ctx, const char *name, void *addr) {
    if (ctx == NULL || name == NULL || name[0] == '\0') {
        return ZEUS_ERR_INVALID_ARG;
    }
    ZeusStr interned = zeus_intern(&ctx->interner, name);
    if (interned.ptr == NULL) {
        return ZEUS_ERR_OUT_OF_MEMORY;
    }
    for (ZeusHostSymbol *cur = ctx->host_sym_head; cur != NULL; cur = cur->next) {
        if (cur->name.ptr == interned.ptr) {
            cur->addr = addr;
            return ZEUS_OK;
        }
    }
    ZeusHostSymbol *node = ZEUS_ARENA_NEW(&ctx->session_arena, ZeusHostSymbol);
    if (node == NULL) {
        return ZEUS_ERR_OUT_OF_MEMORY;
    }
    node->name = interned;
    node->addr = addr;
    node->next = ctx->host_sym_head;
    ctx->host_sym_head = node;
    return ZEUS_OK;
}

#if !defined(ZEUS_INTERP_ONLY)
static void *lookup_host_sym_cb(const char *name, void *userdata) {
    const ZeusContext *ctx = (const ZeusContext *)userdata;
    for (const ZeusHostSymbol *cur = ctx->host_sym_head; cur != NULL; cur = cur->next) {
        if (strcmp(cur->name.ptr, name) == 0) {
            return cur->addr;
        }
    }
    return NULL;
}

static bool cpp_chunk_refill_cb(ZeusTokenList *tokens, void *userdata) {
    ZeusCppStream *cs = (ZeusCppStream *)userdata;
    return zeus_cpp_stream_next_chunk(cs, tokens, 16384u);
}

static bool ir_mod_stream_cb(const ZeusFunc *fn, const ZeusGlobal *local_globals, void *userdata) {
    ZeusIrModStream *ims = (ZeusIrModStream *)userdata;
    if (fn == NULL) {
        return zeus_ir_mod_stream_lower_globals(ims, local_globals);
    }
    return zeus_ir_mod_stream_lower_func(ims, fn, local_globals);
}

typedef struct IrStreamUd {
    const ZeusTarget *target;
    ZeusOptLevel opt_level;
    bool verify_ir;
    ZeusDiagList *diags;
    ZeusIrStream *ir_st;
    ZeusArm64Stream *cg_st;
    ZeusObjImage *obj;
} IrStreamUd;

static bool ir_native_stream_cb(const ZeusFunc *fn, const ZeusGlobal *local_globals, void *userdata) {
    IrStreamUd *ud = (IrStreamUd *)userdata;
    ZeusArch arch = ud->target->arch;
    if (fn == NULL) {
        const ZeusIrData *ir_globals = NULL;
        const ZeusIrData *ir_rodata = NULL;
        if (!zeus_ir_stream_lower_globals(ud->ir_st, local_globals, &ir_globals, &ir_rodata)) {
            return false;
        }
        if (arch == ZEUS_ARCH_ARM64) {
            return zeus_arm64_stream_emit_data(ir_rodata, ir_globals, ud->obj);
        }
        if (arch == ZEUS_ARCH_X86_64) {
            return zeus_x86_64_stream_emit_data(ir_rodata, ir_globals, ud->obj);
        }
        return zeus_rv64_stream_emit_data(ir_rodata, ir_globals, ud->obj);
    }
    const ZeusIrFunc *ir_fn = NULL;
    const ZeusIrData *ir_globals = NULL;
    const ZeusIrData *ir_rodata = NULL;
    if (!zeus_ir_stream_lower_func(ud->ir_st, fn, local_globals, &ir_fn, &ir_globals, &ir_rodata)) {
        return false;
    }
    if (ud->verify_ir && !zeus_ir_verify_func(ir_fn, ud->diags)) {
        return false;
    }
    if (arch == ZEUS_ARCH_ARM64) {
        if (!zeus_arm64_stream_emit_data(ir_rodata, ir_globals, ud->obj)) { return false; }
        return zeus_arm64_stream_emit_func(ud->cg_st, ir_fn, ud->target, ud->opt_level, ud->diags, ud->obj);
    }
    if (arch == ZEUS_ARCH_X86_64) {
        if (!zeus_x86_64_stream_emit_data(ir_rodata, ir_globals, ud->obj)) { return false; }
        return zeus_x86_64_stream_emit_func(ir_fn, ud->target, ud->opt_level, ud->diags, ud->obj);
    }
    if (!zeus_rv64_stream_emit_data(ir_rodata, ir_globals, ud->obj)) { return false; }
    return zeus_rv64_stream_emit_func(ir_fn, ud->target, ud->opt_level, ud->diags, ud->obj);
}

static void clear_last_interp(ZeusContext *ctx) {
    if (ctx == NULL) { return; }
    free(ctx->last_interp_src_heap);
    ctx->last_interp_src_heap = NULL;
    ctx->last_interp_src = NULL;
    ctx->last_interp_src_len = 0u;
    ctx->last_interp_fname = NULL;
    free(ctx->last_interp_files);
    ctx->last_interp_files = NULL;
    ctx->last_interp_file_count = 0u;
}

static ZeusStatus compile_string_impl(ZeusContext *ctx, const char *fname, const char *src,
                                     size_t len, bool mutable_src, FILE *stream_fp) {
    bool safec_on = (ctx->safec_flags & ZEUS_SAFEC_ENABLE) != 0u;
    bool c23_mode = (ctx->std_version == ZEUS_STD_C23);
    bool ubsan_on = (ctx->ubsan_flags & ZEUS_UBSAN_ENABLE) != 0u;

    clear_last_interp(ctx);
    if (ctx->has_obj) {
        zeus_obj_free(&ctx->obj);
        ctx->has_obj = false;
    }
    if (ctx->has_jit) {
        zeus_jit_free(&ctx->jit);
        ctx->has_jit = false;
    }

    if (safec_on && ctx->syntax_only && ctx->safec_bounds_mode == ZEUS_SAFEC_BOUNDS_DEFAULT) {
        ZeusSourceLoc loc = {fname, 1u, 1u, 0u, 0u};
        zeus_diag_emit(ctx->diags.arena != NULL ? &ctx->diags : NULL, ZEUS_DIAG_ERROR, loc,
                      "[SC0093] -fsyntax-only with -fsafe-c requires explicit -fsafe-c-bounds=proven or -fsafe-c-bounds=runtime");
        zeus_diag_emit(&ctx->diags, ZEUS_DIAG_NOTE, loc,
                      "specify -fsafe-c-bounds=proven to verify bounds statically, or -fsafe-c-bounds=runtime if building with runtime checks");
        return ZEUS_ERR_COMPILE;
    }

    zeus_arena_reset(&ctx->func_arena);

    ctx->dep_head = NULL;
    ctx->dep_tail = NULL;
    if (src != NULL) {
        zeus_diag_register_source(&ctx->diags, fname, src, len);
    }

    if (len > 65536u) {
        size_t est_syms = len / 64u;
        if (est_syms > 65536u) { est_syms = 65536u; }
        zeus_interner_reserve(&ctx->interner, est_syms);
    }

    ZeusArena cpp_arena;
    zeus_arena_init(&cpp_arena, len < 4096u ? (16u * 1024u) : (256u * 1024u));

    ZeusCppOptions cpp_opts;
    build_cpp_options(ctx, &cpp_arena, &cpp_opts);
    /* Campaign 22 (C19-4): Do NOT splice `src` in-place because `zeus_diag_register_source()`
     * above retains a pointer to `src` for error-caret line lookup. Deleting `\\\n` in place
     * shifts diagnostic snippet lines down by the number of prior splices. `splice_lines()`
     * already has a zero-copy fast path when no backslash-newlines exist. */
    (void)mutable_src;
    cpp_opts.splice_in_place = false;

    /* Chunked streaming CPP -> Parser -> per-function fast/IR -> ARM64/x86_64/RISCV64 (-O0):
     * Keeps token window (~384 KiB), FuncAstArena (128 KiB), and IR/CG scratch L2-resident! */
    if (!ctx->timings_enabled && !safec_on && !c23_mode && !ubsan_on && !ctx->instrument_functions && !ctx->syntax_only && !ctx->lto_enabled && (stream_fp != NULL || len > 4096u) &&
        ctx->opt_level == ZEUS_OPT_O0 &&
        (ctx->target->arch == ZEUS_ARCH_ARM64 || ctx->target->arch == ZEUS_ARCH_X86_64 ||
         ctx->target->arch == ZEUS_ARCH_RISCV64) &&
        !ctx->emit_debug_info &&
        (ctx->diags.warn_flags & ~((uint32_t)ZEUS_WARN_SUPPRESS_ALL | (uint32_t)ZEUS_WARN_ERROR)) == 0u &&
        (ctx->dump_flags & (ZEUS_DUMP_TOKENS | ZEUS_DUMP_AST | ZEUS_DUMP_IR | ZEUS_DUMP_IR_OPT)) == 0u) {
        ZeusTokenList tokens;
        ZeusCppStream *cs = (stream_fp != NULL)
                               ? zeus_cpp_stream_new_file(fname, stream_fp, len, ctx->target, &cpp_opts,
                                                         &cpp_arena, &ctx->interner, &ctx->diags, &tokens)
                               : zeus_cpp_stream_new(fname, src, len, ctx->target, &cpp_opts,
                                                    &cpp_arena, &ctx->interner, &ctx->diags, &tokens);
        if (cs == NULL) {
            zeus_arena_free(&cpp_arena);
            return ZEUS_ERR_OUT_OF_MEMORY;
        }
        bool first_ok = zeus_cpp_stream_next_chunk(cs, &tokens, 16384u);
        if (!first_ok || zeus_cpp_stream_had_error(cs)) {
            zeus_cpp_stream_free(cs);
            zeus_token_list_free(&tokens);
            zeus_arena_free(&cpp_arena);
            return ZEUS_ERR_COMPILE;
        }
#if !defined(NDEBUG)
        bool stream_verify = true;
#else
        bool stream_verify = (ctx->dump_flags & ZEUS_VERIFY_IR) != 0u;
#endif
        zeus_obj_init(&ctx->obj, ctx->target);
        ctx->obj.target_features = ctx->target_features;
        ctx->obj.verify_ir = stream_verify;
        (void)zeus_buf_reserve(&ctx->obj.text, len / 5u);
        ZeusIrStream ir_st;
        zeus_ir_stream_init(&ir_st, ctx->target, &ctx->interner, &ctx->diags);
        bool is_a64 = (ctx->target->arch == ZEUS_ARCH_ARM64);
        ZeusArm64Stream *cg_st = is_a64 ? zeus_arm64_stream_new() : NULL;
        if (is_a64 && cg_st == NULL) {
            zeus_ir_stream_free(&ir_st);
            zeus_obj_free(&ctx->obj);
            zeus_cpp_stream_free(cs);
            zeus_token_list_free(&tokens);
            zeus_arena_free(&cpp_arena);
            return ZEUS_ERR_OUT_OF_MEMORY;
        }
        IrStreamUd iud = {ctx->target, ctx->opt_level, stream_verify, &ctx->diags, &ir_st, cg_st, &ctx->obj};
        bool stream_ok = false;
        ZeusProgram sprog;
        bool sp_ok = zeus_parse_streaming_chunked(&tokens, ctx->target, &ctx->func_arena,
                                                 &ctx->interner, &ctx->diags,
                                                 ir_native_stream_cb, &iud,
                                                 cpp_chunk_refill_cb, cs,
                                                 true, &stream_ok, &sprog);
        bool cpp_err = zeus_cpp_stream_had_error(cs);
        zeus_cpp_stream_free(cs);
        zeus_token_list_free(&tokens);
        zeus_arena_free(&cpp_arena);
        if (!sp_ok || !stream_ok || cpp_err) {
            if (cg_st != NULL) { zeus_arm64_stream_free(cg_st); }
            zeus_ir_stream_free(&ir_st);
            zeus_obj_free(&ctx->obj);
            return ZEUS_ERR_COMPILE;
        }
        const ZeusIrData *top_globals = NULL;
        const ZeusIrData *top_rodata = NULL;
        bool g_ok = zeus_ir_stream_lower_globals(&ir_st, sprog.globals, &top_globals, &top_rodata) &&
                    (ctx->target->arch == ZEUS_ARCH_ARM64
                         ? zeus_arm64_stream_emit_data(top_rodata, top_globals, &ctx->obj)
                         : (ctx->target->arch == ZEUS_ARCH_X86_64
                                ? zeus_x86_64_stream_emit_data(top_rodata, top_globals, &ctx->obj)
                                : zeus_rv64_stream_emit_data(top_rodata, top_globals, &ctx->obj)));
        if (g_ok) {
            bool emitted_any = true;
            while (emitted_any && g_ok) {
                emitted_any = false;
                for (const ZeusFunc *af = sprog.funcs; af != NULL; af = af->next) {
                    if (!af->is_defined || af->body == NULL) { continue; }
                    bool need_init = af->is_constructor || af->is_destructor;
                    if (!af->is_inline && !af->is_static && !need_init) { continue; }
                    ZeusStr sym = af->asm_name.ptr != NULL ? af->asm_name : af->name;
                    uint32_t sidx = zeus_obj_find_sym(&ctx->obj, sym);
                    bool already_def = (sidx != UINT32_MAX && ctx->obj.syms[sidx].is_defined);
                    if (!already_def && (need_init || sidx != UINT32_MAX)) {
                        if (!ir_native_stream_cb(af, NULL, &iud)) { g_ok = false; break; }
                        emitted_any = true;
                    }
                }
            }
            if (g_ok && (ctx->target->obj_format == ZEUS_OBJ_MACHO ||
                         ctx->target->obj_format == ZEUS_OBJ_COFF)) {
                uint32_t dtor_idx = 0u;
                for (const ZeusFunc *af = sprog.funcs; af != NULL; af = af->next) {
                    if (!af->is_defined || !af->is_destructor) { continue; }
                    ZeusStr dsym = af->asm_name.ptr != NULL ? af->asm_name : af->name;
                    ZeusIrFunc reg_fn;
                    memset(&reg_fn, 0, sizeof(reg_fn));
                    char rname[64];
                    (void)snprintf(rname, sizeof(rname), "__zeus_dtor_reg_%u", dtor_idx++);
                    reg_fn.name = zeus_intern(&ctx->interner, rname);
                    reg_fn.ret_type = IR_VOID;
                    reg_fn.ret_abi.kind = ABI_SCALAR;
                    reg_fn.ret_abi.scalar_ty = IR_VOID;
                    reg_fn.is_static = true;
                    reg_fn.is_defined = true;
                    reg_fn.is_constructor = true;
                    reg_fn.ctor_priority = af->dtor_priority;

                    uint32_t bb = zeus_ir_new_block(&reg_fn);
                    ZeusIrInst *faddr = zeus_ir_alloc_inst(&reg_fn, IR_SYM_ADDR, IR_PTR);
                    faddr->sym = dsym;
                    uint32_t faddr_id = faddr->id;
                    zeus_ir_append_inst(&reg_fn, bb, faddr_id);

                    ZeusAbiType arg_abi;
                    memset(&arg_abi, 0, sizeof(arg_abi));
                    arg_abi.kind = ABI_SCALAR;
                    arg_abi.scalar_ty = IR_PTR;
                    arg_abi.size = ctx->target->ptr_size;
                    arg_abi.align = ctx->target->ptr_size;

                    ZeusIrCallInfo ci;
                    memset(&ci, 0, sizeof(ci));
                    ci.arg_abis = &arg_abi;
                    ci.ret_abi.kind = ABI_SCALAR;
                    ci.ret_abi.scalar_ty = IR_I32;
                    ci.ret_abi.is_signed = true;
                    ci.ret_abi.size = 4u;
                    ci.ret_abi.align = 4u;
                    ci.fixed_arg_count = 1u;

                    uint32_t ap = zeus_ir_alloc_arg_pool(&reg_fn, 1u);
                    reg_fn.arg_pool[ap] = faddr_id;
                    ZeusIrInst *call = zeus_ir_alloc_inst(&reg_fn, IR_CALL, IR_I32);
                    call->sym = zeus_intern(&ctx->interner, "atexit");
                    call->arg_start = ap;
                    call->arg_count = 1u;
                    call->call_ret_ptr = ZEUS_IR_NONE;
                    call->call = &ci;
                    zeus_ir_append_inst(&reg_fn, bb, call->id);

                    ZeusIrInst *ret = zeus_ir_alloc_inst(&reg_fn, IR_RET, IR_VOID);
                    zeus_ir_append_inst(&reg_fn, bb, ret->id);

                    bool rok = (ctx->target->arch == ZEUS_ARCH_ARM64)
                                   ? zeus_arm64_stream_emit_func(cg_st, &reg_fn, ctx->target,
                                                                 ctx->opt_level, &ctx->diags, &ctx->obj)
                                   : (ctx->target->arch == ZEUS_ARCH_X86_64
                                          ? zeus_x86_64_stream_emit_func(&reg_fn, ctx->target,
                                                                         ctx->opt_level, &ctx->diags, &ctx->obj)
                                          : zeus_rv64_stream_emit_func(&reg_fn, ctx->target,
                                                                       ctx->opt_level, &ctx->diags, &ctx->obj));
                    free(reg_fn.blocks);
                    free(reg_fn.insts);
                    free(reg_fn.arg_pool);
                    if (!rok) { g_ok = false; break; }
                }
            }
        }
        if (cg_st != NULL) { zeus_arm64_stream_free(cg_st); }
        zeus_ir_stream_free(&ir_st);
        zeus_arena_reset(&ctx->func_arena);
        if (!g_ok) {
            zeus_obj_free(&ctx->obj);
            return ZEUS_ERR_COMPILE;
        }
        apply_default_vis_obj(ctx, &ctx->obj);
        ctx->has_obj = true;
        if ((ctx->dump_flags & ZEUS_DUMP_ASM) != 0u) {
            zeus_obj_dump(&ctx->obj, stderr);
        }
        return ZEUS_OK;
    }

    /* Streaming per-function AST -> IR lowering for -O1/-O2 (and non-ARM64 -O0) on larger TUs:
     * recycles FuncAstArena after every function body so AST nodes are never retained for the TU! */
    if (!ctx->timings_enabled && !safec_on && !c23_mode && !ubsan_on && !ctx->instrument_functions && !ctx->syntax_only && !ctx->lto_enabled && (stream_fp != NULL || len > 4096u) &&
        (ctx->diags.warn_flags & ~((uint32_t)ZEUS_WARN_SUPPRESS_ALL | (uint32_t)ZEUS_WARN_ERROR)) == 0u &&
        (ctx->dump_flags & (ZEUS_DUMP_TOKENS | ZEUS_DUMP_AST)) == 0u) {
        ZeusTokenList tokens;
        ZeusCppStream *cs = (stream_fp != NULL)
                               ? zeus_cpp_stream_new_file(fname, stream_fp, len, ctx->target, &cpp_opts,
                                                         &cpp_arena, &ctx->interner, &ctx->diags, &tokens)
                               : zeus_cpp_stream_new(fname, src, len, ctx->target, &cpp_opts,
                                                    &cpp_arena, &ctx->interner, &ctx->diags, &tokens);
        if (cs == NULL) {
            zeus_arena_free(&cpp_arena);
            return ZEUS_ERR_OUT_OF_MEMORY;
        }
        bool first_ok = zeus_cpp_stream_next_chunk(cs, &tokens, 16384u);
        if (!first_ok || zeus_cpp_stream_had_error(cs)) {
            zeus_cpp_stream_free(cs);
            zeus_token_list_free(&tokens);
            zeus_arena_free(&cpp_arena);
            return ZEUS_ERR_COMPILE;
        }
        ZeusIrModule ir_mod;
        ZeusIrModStream ims;
        zeus_ir_mod_stream_init(&ims, ctx->target, &ctx->func_arena, &ctx->interner,
                               &ctx->diags, ctx->emit_debug_info, &ir_mod);
        bool stream_ok = false;
        ZeusProgram sprog;
        bool sp_ok = zeus_parse_streaming_chunked(&tokens, ctx->target, &ctx->func_arena,
                                                 &ctx->interner, &ctx->diags,
                                                 ir_mod_stream_cb, &ims,
                                                 cpp_chunk_refill_cb, cs,
                                                 true, &stream_ok, &sprog);
        bool cpp_err = zeus_cpp_stream_had_error(cs);
        zeus_cpp_stream_free(cs);
        zeus_token_list_free(&tokens);
        zeus_arena_free(&cpp_arena);
        if (!sp_ok || !stream_ok || cpp_err || !zeus_ir_mod_stream_finish(&ims, &sprog)) {
            zeus_ir_module_free(&ir_mod);
            return ZEUS_ERR_COMPILE;
        }
        ir_mod.src_filename = zeus_intern(&ctx->interner, fname).ptr;
        if ((ctx->dump_flags & ZEUS_DUMP_IR) != 0u) {
            zeus_ir_dump(&ir_mod, stderr);
        }
#if !defined(NDEBUG)
        bool should_verify = true;
#else
        bool should_verify = (ctx->dump_flags & ZEUS_VERIFY_IR) != 0u;
#endif
        if (should_verify && !zeus_ir_verify(&ir_mod, &ctx->diags)) {
            zeus_ir_module_free(&ir_mod);
            return ZEUS_ERR_COMPILE;
        }
        ir_mod.target_features = ctx->target_features;
        if (ctx->opt_level >= ZEUS_OPT_O1) {
            ZeusOptConfig ocfg;
            build_opt_config(ctx, &ocfg);
            if (!zeus_opt_module_ex(&ir_mod, ctx->opt_level, should_verify, &ocfg, &ctx->diags)) {
                zeus_ir_module_free(&ir_mod);
                return ZEUS_ERR_COMPILE;
            }
            if ((ctx->dump_flags & ZEUS_DUMP_IR_OPT) != 0u) {
                zeus_ir_dump(&ir_mod, stderr);
            }
        }
        zeus_obj_init(&ctx->obj, ctx->target);
        ctx->obj.emit_debug_info = ctx->emit_debug_info;
        ctx->obj.target_features = ctx->target_features;
        ctx->obj.verify_ir = should_verify;
        ctx->obj.debug_filename = ir_mod.src_filename;
        apply_default_vis_ir(ctx, &ir_mod);
        if (ctx->lto_enabled &&
            !zeus_ir_bc_encode(&ir_mod, &ctx->obj.lto_ir, &ctx->diags)) {
            zeus_ir_module_free(&ir_mod);
            zeus_obj_free(&ctx->obj);
            zeus_arena_reset(&ctx->func_arena);
            return ZEUS_ERR_COMPILE;
        }
        bool cg_ok = false;
        if (ctx->target->arch == ZEUS_ARCH_ARM64) {
            cg_ok = zeus_arm64_codegen(&ir_mod, ctx->opt_level, &ctx->diags, &ctx->obj);
        } else if (zeus_arch_is_wasm(ctx->target->arch)) {
            cg_ok = run_wasm_codegen_ctx(ctx, &ir_mod);
        } else if (ctx->target->arch == ZEUS_ARCH_X86_64) {
            cg_ok = zeus_x86_64_codegen(&ir_mod, ctx->opt_level, &ctx->diags, &ctx->obj);
        } else if (ctx->target->arch == ZEUS_ARCH_RISCV64) {
            cg_ok = zeus_rv64_codegen(&ir_mod, ctx->opt_level, &ctx->diags, &ctx->obj);
        } else {
            ZeusSourceLoc loc = {fname, 0u, 0u, 0u, 0u};
            zeus_diag_emitf(&ctx->diags, ZEUS_DIAG_ERROR, loc,
                           "backend for target '%s' is not implemented yet", ctx->target->name);
            zeus_ir_module_free(&ir_mod);
            zeus_obj_free(&ctx->obj);
            return ZEUS_ERR_UNSUPPORTED;
        }
        zeus_ir_module_free(&ir_mod);
        zeus_arena_reset(&ctx->func_arena);
        if (!cg_ok) {
            zeus_obj_free(&ctx->obj);
            return ZEUS_ERR_COMPILE;
        }
        apply_default_vis_obj(ctx, &ctx->obj);
        ctx->has_obj = true;
        if ((ctx->dump_flags & ZEUS_DUMP_ASM) != 0u) {
            zeus_obj_dump(&ctx->obj, stderr);
        }
        return ZEUS_OK;
    }

    ZeusTokenList tokens;
    uint64_t t_pp = ctx->timings_enabled ? zeus_now_us() : 0u;
    bool pp_ok = zeus_preprocess(fname, src, len, ctx->target, &cpp_opts,
                                &cpp_arena, &ctx->interner, &ctx->diags, &tokens);
    if (ctx->timings_enabled) { zeus_add_elapsed(&ctx->timings.preprocess_us, t_pp); }
    /* Intern token filenames into session-lifetime interner before freeing cpp_arena! */
    for (uint32_t fi = 0u; fi < tokens.file_count; fi++) {
        if (tokens.files[fi] != NULL) {
            tokens.files[fi] = zeus_intern(&ctx->interner, tokens.files[fi]).ptr;
        }
    }
    zeus_arena_free(&cpp_arena);

    if ((ctx->dump_flags & ZEUS_DUMP_TOKENS) != 0u) {
        zeus_tokens_dump(&tokens, stderr);
    }
    if (!pp_ok) {
        zeus_token_list_free(&tokens);
        return ZEUS_ERR_COMPILE;
    }

    /* General ISO C11 per-function streaming (-O0): Parse 1 func -> IR -> ARM64 (arm64_o0) -> reset! */
    if (!ctx->timings_enabled && !safec_on && !c23_mode && !ubsan_on && !ctx->instrument_functions && !ctx->syntax_only && !ctx->lto_enabled &&
        ctx->opt_level == ZEUS_OPT_O0 && ctx->target->arch == ZEUS_ARCH_ARM64 && !ctx->emit_debug_info &&
        (ctx->diags.warn_flags & ~((uint32_t)ZEUS_WARN_SUPPRESS_ALL | (uint32_t)ZEUS_WARN_ERROR)) == 0u &&
        (ctx->dump_flags & (ZEUS_DUMP_AST | ZEUS_DUMP_IR | ZEUS_DUMP_IR_OPT)) == 0u) {
#if !defined(NDEBUG)
        bool stream_verify = true;
#else
        bool stream_verify = (ctx->dump_flags & ZEUS_VERIFY_IR) != 0u;
#endif
        zeus_obj_init(&ctx->obj, ctx->target);
        ctx->obj.target_features = ctx->target_features;
        ctx->obj.verify_ir = stream_verify;
        if (len > 4096u) {
            (void)zeus_buf_reserve(&ctx->obj.text, len / 4u + 4096u);
        }
        ZeusIrStream ir_st;
        zeus_ir_stream_init(&ir_st, ctx->target, &ctx->interner, &ctx->diags);
        ZeusArm64Stream *cg_st = zeus_arm64_stream_new();
        if (cg_st == NULL) {
            zeus_ir_stream_free(&ir_st);
            zeus_obj_free(&ctx->obj);
            zeus_token_list_free(&tokens);
            return ZEUS_ERR_OUT_OF_MEMORY;
        }
        IrStreamUd iud = {ctx->target, ctx->opt_level, stream_verify, &ctx->diags, &ir_st, cg_st, &ctx->obj};
        bool stream_ok = false;
        ZeusProgram sprog;
        bool sp_ok = zeus_parse_streaming(&tokens, ctx->target, &ctx->func_arena,
                                         &ctx->interner, &ctx->diags,
                                         ir_native_stream_cb, &iud, true, &stream_ok, &sprog);
        zeus_token_list_free(&tokens);
        if (!sp_ok || !stream_ok) {
            zeus_arm64_stream_free(cg_st);
            zeus_ir_stream_free(&ir_st);
            zeus_obj_free(&ctx->obj);
            return ZEUS_ERR_COMPILE;
        }
        const ZeusIrData *top_globals = NULL;
        const ZeusIrData *top_rodata = NULL;
        bool g_ok = zeus_ir_stream_lower_globals(&ir_st, sprog.globals, &top_globals, &top_rodata) &&
                    zeus_arm64_stream_emit_data(top_rodata, top_globals, &ctx->obj);
        if (g_ok) {
            /* Emit constructors/destructors and referenced static/inline functions */
            bool emitted_any = true;
            while (emitted_any && g_ok) {
                emitted_any = false;
                for (const ZeusFunc *af = sprog.funcs; af != NULL; af = af->next) {
                    if (!af->is_defined || af->body == NULL) {
                        continue;
                    }
                    bool need_init = af->is_constructor || af->is_destructor;
                    if (!af->is_inline && !af->is_static && !need_init) {
                        continue;
                    }
                    ZeusStr sym = af->asm_name.ptr != NULL ? af->asm_name : af->name;
                    uint32_t sidx = zeus_obj_find_sym(&ctx->obj, sym);
                    bool already_def = (sidx != UINT32_MAX && ctx->obj.syms[sidx].is_defined);
                    if (!already_def && (need_init || sidx != UINT32_MAX)) {
                        if (!ir_native_stream_cb(af, NULL, &iud)) {
                            g_ok = false;
                            break;
                        }
                        emitted_any = true;
                    }
                }
            }
            if (g_ok && (ctx->target->obj_format == ZEUS_OBJ_MACHO ||
                         ctx->target->obj_format == ZEUS_OBJ_COFF)) {
                uint32_t dtor_idx = 0u;
                for (const ZeusFunc *af = sprog.funcs; af != NULL; af = af->next) {
                    if (!af->is_defined || !af->is_destructor) { continue; }
                    ZeusStr dsym = af->asm_name.ptr != NULL ? af->asm_name : af->name;
                    ZeusIrFunc reg_fn;
                    memset(&reg_fn, 0, sizeof(reg_fn));
                    char rname[64];
                    (void)snprintf(rname, sizeof(rname), "__zeus_dtor_reg_%u", dtor_idx++);
                    reg_fn.name = zeus_intern(&ctx->interner, rname);
                    reg_fn.ret_type = IR_VOID;
                    reg_fn.ret_abi.kind = ABI_SCALAR;
                    reg_fn.ret_abi.scalar_ty = IR_VOID;
                    reg_fn.is_static = true;
                    reg_fn.is_defined = true;
                    reg_fn.is_constructor = true;
                    reg_fn.ctor_priority = af->dtor_priority;

                    uint32_t bb = zeus_ir_new_block(&reg_fn);
                    ZeusIrInst *faddr = zeus_ir_alloc_inst(&reg_fn, IR_SYM_ADDR, IR_PTR);
                    faddr->sym = dsym;
                    uint32_t faddr_id = faddr->id;
                    zeus_ir_append_inst(&reg_fn, bb, faddr_id);

                    ZeusAbiType arg_abi;
                    memset(&arg_abi, 0, sizeof(arg_abi));
                    arg_abi.kind = ABI_SCALAR;
                    arg_abi.scalar_ty = IR_PTR;
                    arg_abi.size = ctx->target->ptr_size;
                    arg_abi.align = ctx->target->ptr_size;

                    ZeusIrCallInfo ci;
                    memset(&ci, 0, sizeof(ci));
                    ci.arg_abis = &arg_abi;
                    ci.ret_abi.kind = ABI_SCALAR;
                    ci.ret_abi.scalar_ty = IR_I32;
                    ci.ret_abi.is_signed = true;
                    ci.ret_abi.size = 4u;
                    ci.ret_abi.align = 4u;
                    ci.fixed_arg_count = 1u;

                    uint32_t ap = zeus_ir_alloc_arg_pool(&reg_fn, 1u);
                    reg_fn.arg_pool[ap] = faddr_id;
                    ZeusIrInst *call = zeus_ir_alloc_inst(&reg_fn, IR_CALL, IR_I32);
                    call->sym = zeus_intern(&ctx->interner, "atexit");
                    call->arg_start = ap;
                    call->arg_count = 1u;
                    call->call_ret_ptr = ZEUS_IR_NONE;
                    call->call = &ci;
                    zeus_ir_append_inst(&reg_fn, bb, call->id);

                    ZeusIrInst *ret = zeus_ir_alloc_inst(&reg_fn, IR_RET, IR_VOID);
                    zeus_ir_append_inst(&reg_fn, bb, ret->id);

                    bool rok = zeus_arm64_stream_emit_func(cg_st, &reg_fn, ctx->target,
                                                          ctx->opt_level, &ctx->diags, &ctx->obj);
                    free(reg_fn.blocks);
                    free(reg_fn.insts);
                    free(reg_fn.arg_pool);
                    if (!rok) { g_ok = false; break; }
                }
            }
        }
        zeus_arm64_stream_free(cg_st);
        zeus_ir_stream_free(&ir_st);
        zeus_arena_reset(&ctx->func_arena);
        if (!g_ok) {
            zeus_obj_free(&ctx->obj);
            return ZEUS_ERR_COMPILE;
        }
        apply_default_vis_obj(ctx, &ctx->obj);
        ctx->has_obj = true;
        if ((ctx->dump_flags & ZEUS_DUMP_ASM) != 0u) {
            zeus_obj_dump(&ctx->obj, stderr);
        }
        return ZEUS_OK;
    }

    ZeusProgram prog;
    uint64_t t_parse = ctx->timings_enabled ? zeus_now_us() : 0u;
    bool parse_ok = zeus_parse_std(&tokens, ctx->target, &ctx->func_arena, &ctx->interner,
                                  &ctx->diags, safec_on, c23_mode, &prog);
    if (ctx->timings_enabled) { zeus_add_elapsed(&ctx->timings.parse_us, t_parse); }
    zeus_token_list_free(&tokens);
    if ((ctx->dump_flags & ZEUS_DUMP_AST) != 0u) {
        zeus_ast_dump(&prog, stderr);
    }
    if (!parse_ok) {
        return ZEUS_ERR_COMPILE;
    }

    if (safec_on) {
        uint64_t t_sc = ctx->timings_enabled ? zeus_now_us() : 0u;
        uint32_t sc_flags = ctx->safec_flags |
                            ((ctx->sandbox_flags & ZEUS_SANDBOX_FORBID_UNSAFE) != 0u ? ZEUS_SAFEC_FORBID_UNSAFE : 0u);
        bool sc_ok = zeus_safec_check_program(&prog, ctx->target, &ctx->func_arena, &ctx->interner,
                                              &ctx->diags, sc_flags, ctx->safec_bounds_mode,
                                              ctx->dump_flags, &ctx->safec_contracts);
        if (ctx->timings_enabled) { zeus_add_elapsed(&ctx->timings.safec_us, t_sc); }
        if (!sc_ok) {
            return ZEUS_ERR_COMPILE;
        }
    }

    if (ctx->syntax_only) {
        if (safec_on) {
            zeus_safec_emit_unused_unsafe_warnings(&prog, &ctx->diags, ctx->safec_flags);
            if (ctx->diags.error_count > 0u) { return ZEUS_ERR_COMPILE; }
        }
        return ZEUS_OK;
    }

    ZeusIrModule ir_mod;
    uint64_t t_ir = ctx->timings_enabled ? zeus_now_us() : 0u;
    bool ir_ok = zeus_ir_build_ext(&prog, ctx->target, &ctx->func_arena, &ctx->interner, &ctx->diags,
                                   ctx->emit_debug_info, ctx->safec_flags, ctx->ubsan_flags,
                                   &ctx->safec_contracts, ctx->instrument_functions, &ir_mod);
    if (ctx->timings_enabled) { zeus_add_elapsed(&ctx->timings.ir_build_us, t_ir); }
    if (!ir_ok) {
        zeus_ir_module_free(&ir_mod);
        return ZEUS_ERR_COMPILE;
    }
    if ((ctx->safec_flags & ZEUS_SAFEC_ENABLE) != 0u) {
        zeus_safec_emit_unused_unsafe_warnings(&prog, &ctx->diags, ctx->safec_flags);
        if (ctx->diags.error_count > 0u) {
            zeus_ir_module_free(&ir_mod);
            return ZEUS_ERR_COMPILE;
        }
        sc_contract_emit_ir(&ir_mod, &prog, ctx->target, &ctx->func_arena, &ctx->interner,
                            ctx->safec_flags);
    }
    ir_mod.src_filename = zeus_intern(&ctx->interner, fname).ptr;

    if ((ctx->dump_flags & ZEUS_DUMP_IR) != 0u) {
        zeus_ir_dump(&ir_mod, stderr);
    }

    /* Always verify IR in debug builds or when --verify-ir is requested */
#if !defined(NDEBUG)
    bool should_verify = true;
#else
    bool should_verify = (ctx->dump_flags & ZEUS_VERIFY_IR) != 0u;
#endif
    if (should_verify && !zeus_ir_verify(&ir_mod, &ctx->diags)) {
        zeus_ir_module_free(&ir_mod);
        return ZEUS_ERR_COMPILE;
    }

    ir_mod.target_features = ctx->target_features;
    if (ctx->opt_level >= ZEUS_OPT_O1) {
        uint64_t t_opt = ctx->timings_enabled ? zeus_now_us() : 0u;
        ZeusOptConfig ocfg;
        build_opt_config(ctx, &ocfg);
        bool opt_ok = zeus_opt_module_ex(&ir_mod, ctx->opt_level, should_verify, &ocfg, &ctx->diags);
        if (ctx->timings_enabled) { zeus_add_elapsed(&ctx->timings.opt_us, t_opt); }
        if (!opt_ok) {
            zeus_ir_module_free(&ir_mod);
            return ZEUS_ERR_COMPILE;
        }
        if ((ctx->dump_flags & ZEUS_DUMP_IR_OPT) != 0u) {
            zeus_ir_dump(&ir_mod, stderr);
        }
    } else if (safec_on) {
        zeus_ir_check_always_traps(&ir_mod, &ctx->diags);
        if (ctx->diags.error_count > 0u) {
            zeus_ir_module_free(&ir_mod);
            return ZEUS_ERR_COMPILE;
        }
    }

    zeus_obj_init(&ctx->obj, ctx->target);
    ctx->obj.emit_debug_info = ctx->emit_debug_info;
    ctx->obj.target_features = ctx->target_features;
    ctx->obj.verify_ir = should_verify;
    ctx->obj.debug_filename = ir_mod.src_filename;
    apply_default_vis_ir(ctx, &ir_mod);
    if (ctx->lto_enabled &&
        !zeus_ir_bc_encode(&ir_mod, &ctx->obj.lto_ir, &ctx->diags)) {
        zeus_ir_module_free(&ir_mod);
        zeus_obj_free(&ctx->obj);
        return ZEUS_ERR_COMPILE;
    }
    uint64_t t_cg = ctx->timings_enabled ? zeus_now_us() : 0u;
    bool cg_ok = false;
    if (ctx->target->arch == ZEUS_ARCH_ARM64) {
        cg_ok = zeus_arm64_codegen(&ir_mod, ctx->opt_level, &ctx->diags, &ctx->obj);
    } else if (zeus_arch_is_wasm(ctx->target->arch)) {
        cg_ok = run_wasm_codegen_ctx(ctx, &ir_mod);
    } else if (ctx->target->arch == ZEUS_ARCH_X86_64) {
        cg_ok = zeus_x86_64_codegen(&ir_mod, ctx->opt_level, &ctx->diags, &ctx->obj);
    } else if (ctx->target->arch == ZEUS_ARCH_RISCV64) {
        cg_ok = zeus_rv64_codegen(&ir_mod, ctx->opt_level, &ctx->diags, &ctx->obj);
    } else {
        ZeusSourceLoc loc = {fname, 0u, 0u, 0u, 0u};
        zeus_diag_emitf(&ctx->diags, ZEUS_DIAG_ERROR, loc,
                       "backend for target '%s' is not implemented yet", ctx->target->name);
        zeus_ir_module_free(&ir_mod);
        zeus_obj_free(&ctx->obj);
        return ZEUS_ERR_UNSUPPORTED;
    }
    if (ctx->timings_enabled) { zeus_add_elapsed(&ctx->timings.codegen_us, t_cg); }
    zeus_ir_module_free(&ir_mod);
    if (!cg_ok) {
        zeus_obj_free(&ctx->obj);
        return ZEUS_ERR_COMPILE;
    }
    apply_default_vis_obj(ctx, &ctx->obj);
    ctx->has_obj = true;

    if ((ctx->dump_flags & ZEUS_DUMP_ASM) != 0u) {
        zeus_obj_dump(&ctx->obj, stderr);
    }
    return ZEUS_OK;
}

ZeusStatus zeus_compile_string(ZeusContext *ctx, const char *filename, const char *src, size_t len) {
    if (ctx == NULL || src == NULL) {
        return ZEUS_ERR_INVALID_ARG;
    }
    const char *fname = filename != NULL ? filename : "<memory>";
    ZeusStatus st = compile_string_impl(ctx, fname, src, len, false, NULL);
    zeus_diag_clear_sources(&ctx->diags);
    if (st == ZEUS_OK) {
        free(ctx->last_interp_src_heap);
        ctx->last_interp_src_heap = NULL;
        ctx->last_interp_file_count = 0u;
        ctx->last_interp_fname = zeus_intern(&ctx->interner, fname).ptr;
        ctx->last_interp_src_len = len;
        if (len <= 4096u) {
            char *cp = (char *)zeus_arena_alloc(&ctx->session_arena, len + 1u);
            if (cp != NULL) {
                if (len > 0u) { memcpy(cp, src, len); }
                cp[len] = '\0';
                ctx->last_interp_src = cp;
            }
        } else {
            char *cp = (char *)malloc(len + 1u);
            if (cp != NULL) {
                memcpy(cp, src, len);
                cp[len] = '\0';
                ctx->last_interp_src_heap = cp;
                ctx->last_interp_src = cp;
            }
        }
    }
    return st;
}

ZeusStatus zeus_compile_file(ZeusContext *ctx, const char *path) {
    if (ctx == NULL || path == NULL || path[0] == '\0') {
        return ZEUS_ERR_INVALID_ARG;
    }
    clear_last_interp(ctx);

    if (strcmp(path, "-") == 0) {
        ZeusBuf inb;
        zeus_buf_init(&inb);
        uint8_t chunk[4096];
        for (;;) {
            size_t n = fread(chunk, 1u, sizeof(chunk), stdin);
            if (n > 0u && !zeus_buf_push_bytes(&inb, chunk, n)) {
                zeus_buf_free(&inb);
                return ZEUS_ERR_OUT_OF_MEMORY;
            }
            if (n < sizeof(chunk)) { break; }
        }
        if (!zeus_buf_push_u8(&inb, 0u)) {
            zeus_buf_free(&inb);
            return ZEUS_ERR_OUT_OF_MEMORY;
        }
        ZeusStatus st = zeus_compile_string(ctx, "<stdin>", (const char *)inb.data, inb.len - 1u);
        zeus_buf_free(&inb);
        return st;
    }

    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        ZeusSourceLoc loc = {path, 0u, 0u, 0u, 0u};
        zeus_diag_emitf(&ctx->diags, ZEUS_DIAG_ERROR, loc, "cannot open input file '%s'", path);
        return ZEUS_ERR_IO;
    }

    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return ZEUS_ERR_IO;
    }
    long file_size = ftell(fp);
    if (file_size < 0) {
        fclose(fp);
        return ZEUS_ERR_IO;
    }
    if (fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return ZEUS_ERR_IO;
    }

    size_t len = (size_t)file_size;
    bool safec_on = (ctx->safec_flags & ZEUS_SAFEC_ENABLE) != 0u;
    bool c23_mode = (ctx->std_version == ZEUS_STD_C23);
    bool ubsan_on = (ctx->ubsan_flags & ZEUS_UBSAN_ENABLE) != 0u;
    bool can_stream_fp = (!ctx->timings_enabled && !safec_on && !c23_mode && !ubsan_on && !ctx->instrument_functions && !ctx->syntax_only &&
                          !ctx->lto_enabled && len > 2u * 1024u * 1024u &&
                          (ctx->diags.warn_flags & ~((uint32_t)ZEUS_WARN_SUPPRESS_ALL | (uint32_t)ZEUS_WARN_ERROR)) == 0u &&
                          (ctx->dump_flags & (ZEUS_DUMP_TOKENS | ZEUS_DUMP_AST)) == 0u);
    ZeusStatus st;
    if (can_stream_fp) {
        st = compile_string_impl(ctx, path, NULL, len, false, fp);
        zeus_diag_clear_sources(&ctx->diags);
        fclose(fp);
    } else {
        size_t alloc_len = 0;
        if (!zeus_add_size(len, 1u, &alloc_len)) {
            fclose(fp);
            return ZEUS_ERR_LIMIT;
        }

        char *buf = (char *)malloc(alloc_len);
        if (buf == NULL) {
            fclose(fp);
            return ZEUS_ERR_OUT_OF_MEMORY;
        }
        if (len > 0 && fread(buf, 1u, len, fp) != len) {
            free(buf);
            fclose(fp);
            ZeusSourceLoc loc = {path, 0u, 0u, 0u, 0u};
            zeus_diag_emitf(&ctx->diags, ZEUS_DIAG_ERROR, loc, "failed reading input file '%s'", path);
            return ZEUS_ERR_IO;
        }
        buf[len] = '\0';
        fclose(fp);

        st = compile_string_impl(ctx, path, buf, len, true, NULL);
        zeus_diag_clear_sources(&ctx->diags);
        free(buf);
    }
    if (st == ZEUS_OK) {
        free(ctx->last_interp_src_heap);
        ctx->last_interp_src_heap = NULL;
        ctx->last_interp_src = NULL;
        ctx->last_interp_src_len = 0u;
        if (ctx->last_interp_files == NULL) {
            ctx->last_interp_files = (const char **)malloc(sizeof(const char *));
        }
        if (ctx->last_interp_files != NULL) {
            ctx->last_interp_files[0] = zeus_arena_strdup(&ctx->session_arena, path);
            ctx->last_interp_file_count = (ctx->last_interp_files[0] != NULL) ? 1u : 0u;
        }
    }
    return st;
}
#else
ZeusStatus zeus_compile_string(ZeusContext *ctx, const char *filename, const char *src, size_t len) {
    (void)ctx; (void)filename; (void)src; (void)len;
    return ZEUS_ERR_UNSUPPORTED;
}
ZeusStatus zeus_compile_file(ZeusContext *ctx, const char *path) {
    (void)ctx; (void)path;
    return ZEUS_ERR_UNSUPPORTED;
}
#endif /* !ZEUS_INTERP_ONLY */

static size_t tu_ptr_hash(const void *p) {
    uint64_t x = (uint64_t)(uintptr_t)p;
    x ^= x >> 33;
    x *= UINT64_C(0xff51afd7ed558ccd);
    x ^= x >> 33;
    x *= UINT64_C(0xc4ceb9fe1a85ec53);
    x ^= x >> 33;
    return (size_t)x;
}

typedef struct TuSymRename {
    const char *old_ptr;
    ZeusStr new_str;
} TuSymRename;

typedef struct TuRenameMap {
    TuSymRename *slots;
    size_t cap;
    size_t count;
} TuRenameMap;

static void tu_rename_map_free(TuRenameMap *m) {
    free(m->slots);
    m->slots = NULL;
    m->cap = 0u;
    m->count = 0u;
}

static bool tu_rename_map_grow(TuRenameMap *m) {
    size_t new_cap = 64u;
    if (m->cap != 0u) {
        if (!zeus_mul_size(m->cap, 2u, &new_cap)) { return false; }
    }
    size_t bytes = 0u;
    if (!zeus_mul_size(new_cap, sizeof(TuSymRename), &bytes)) { return false; }
    TuSymRename *ns = (TuSymRename *)calloc(1u, bytes);
    if (ns == NULL) { return false; }
    size_t mask = new_cap - 1u;
    for (size_t i = 0u; i < m->cap; i++) {
        if (m->slots[i].old_ptr != NULL) {
            size_t idx = tu_ptr_hash(m->slots[i].old_ptr) & mask;
            while (ns[idx].old_ptr != NULL) { idx = (idx + 1u) & mask; }
            ns[idx] = m->slots[i];
        }
    }
    free(m->slots);
    m->slots = ns;
    m->cap = new_cap;
    return true;
}

static ZeusStr tu_lookup_rename(const TuRenameMap *m, ZeusStr s) {
    if (s.ptr == NULL || m->cap == 0u) { return s; }
    size_t mask = m->cap - 1u;
    size_t idx = tu_ptr_hash(s.ptr) & mask;
    for (;;) {
        const char *k = m->slots[idx].old_ptr;
        if (k == NULL) { return s; }
        if (k == s.ptr) { return m->slots[idx].new_str; }
        idx = (idx + 1u) & mask;
    }
}

static bool tu_add_rename(TuRenameMap *m, ZeusInterner *interner, size_t tu_idx, ZeusStr old_s) {
    if (old_s.ptr == NULL) { return true; }
    if (m->cap == 0u || (m->count + 1u) * 2u > m->cap) {
        if (!tu_rename_map_grow(m)) { return false; }
    }
    size_t mask = m->cap - 1u;
    size_t idx = tu_ptr_hash(old_s.ptr) & mask;
    for (;;) {
        const char *k = m->slots[idx].old_ptr;
        if (k == old_s.ptr) { return true; }
        if (k == NULL) { break; }
        idx = (idx + 1u) & mask;
    }
    char pfx[32];
    int pn = snprintf(pfx, sizeof(pfx), "__tu%zu_", tu_idx);
    if (pn <= 0) { return false; }
    size_t tot = 0u;
    size_t alloc_sz = 0u;
    if (!zeus_add_size((size_t)pn, old_s.len, &tot) ||
        !zeus_add_size(tot, 1u, &alloc_sz)) {
        return false;
    }
    char *tmp = (char *)malloc(alloc_sz);
    if (tmp == NULL) { return false; }
    memcpy(tmp, pfx, (size_t)pn);
    memcpy(tmp + pn, old_s.ptr, old_s.len);
    tmp[tot] = '\0';
    ZeusStr ns = zeus_intern_n(interner, tmp, tot);
    free(tmp);
    if (ns.ptr == NULL) { return false; }
    m->slots[idx].old_ptr = old_s.ptr;
    m->slots[idx].new_str = ns;
    m->count++;
    return true;
}

typedef struct TuPtrMapSlot {
    const char *key;
    void *val;
} TuPtrMapSlot;

typedef struct TuPtrMap {
    TuPtrMapSlot *slots;
    size_t cap;
    size_t count;
} TuPtrMap;

typedef struct IrMergeState {
    TuPtrMap globals;
    TuPtrMap funcs;
} IrMergeState;

static void tu_ptr_map_free(TuPtrMap *m) {
    free(m->slots);
    m->slots = NULL;
    m->cap = 0u;
    m->count = 0u;
}

static bool tu_ptr_map_grow(TuPtrMap *m) {
    size_t new_cap = 64u;
    if (m->cap != 0u) {
        if (!zeus_mul_size(m->cap, 2u, &new_cap)) { return false; }
    }
    size_t bytes = 0u;
    if (!zeus_mul_size(new_cap, sizeof(TuPtrMapSlot), &bytes)) { return false; }
    TuPtrMapSlot *ns = (TuPtrMapSlot *)calloc(1u, bytes);
    if (ns == NULL) { return false; }
    size_t mask = new_cap - 1u;
    for (size_t i = 0u; i < m->cap; i++) {
        if (m->slots[i].key != NULL) {
            size_t idx = tu_ptr_hash(m->slots[i].key) & mask;
            while (ns[idx].key != NULL) { idx = (idx + 1u) & mask; }
            ns[idx] = m->slots[i];
        }
    }
    free(m->slots);
    m->slots = ns;
    m->cap = new_cap;
    return true;
}

static void *tu_ptr_map_get(const TuPtrMap *m, const char *key) {
    if (key == NULL || m->cap == 0u) { return NULL; }
    size_t mask = m->cap - 1u;
    size_t idx = tu_ptr_hash(key) & mask;
    for (;;) {
        const char *k = m->slots[idx].key;
        if (k == NULL) { return NULL; }
        if (k == key) { return m->slots[idx].val; }
        idx = (idx + 1u) & mask;
    }
}

static bool tu_ptr_map_put(TuPtrMap *m, const char *key, void *val) {
    if (key == NULL) { return true; }
    if (m->cap == 0u || (m->count + 1u) * 2u > m->cap) {
        if (!tu_ptr_map_grow(m)) { return false; }
    }
    size_t mask = m->cap - 1u;
    size_t idx = tu_ptr_hash(key) & mask;
    for (;;) {
        const char *k = m->slots[idx].key;
        if (k == NULL) {
            m->slots[idx].key = key;
            m->slots[idx].val = val;
            m->count++;
            return true;
        }
        if (k == key) {
            m->slots[idx].val = val;
            return true;
        }
        idx = (idx + 1u) & mask;
    }
}

static void ir_merge_state_init(IrMergeState *ms) {
    memset(ms, 0, sizeof(*ms));
}

static void ir_merge_state_free(IrMergeState *ms) {
    tu_ptr_map_free(&ms->globals);
    tu_ptr_map_free(&ms->funcs);
}

static void ir_func_free_arrays(ZeusIrFunc *fn) {
    free(fn->blocks);
    free(fn->insts);
    free(fn->inst_lines);
    free(fn->trap_infos);
    free(fn->arg_pool);
    fn->blocks = NULL;
    fn->insts = NULL;
    fn->inst_lines = NULL;
    fn->trap_infos = NULL;
    fn->arg_pool = NULL;
}

static bool ir_merge_tu(ZeusIrModule *merged, ZeusIrModule *tu, size_t tu_idx,
                        ZeusInterner *interner, IrMergeState *ms) {
    merged->interner = interner;
    merged->safec_enabled |= tu->safec_enabled;
    TuRenameMap ren;
    memset(&ren, 0, sizeof(ren));
    bool ok = true;

    for (ZeusIrData *d = tu->rodata; d != NULL && ok; d = d->next) {
        ok = tu_add_rename(&ren, interner, tu_idx, d->name);
    }
    for (ZeusIrData *d = tu->globals; d != NULL && ok; d = d->next) {
        if (d->is_static) {
            ok = tu_add_rename(&ren, interner, tu_idx, d->name);
        }
    }
    for (ZeusIrFunc *fn = tu->funcs; fn != NULL && ok; fn = fn->next) {
        if (fn->is_static) {
            ok = tu_add_rename(&ren, interner, tu_idx, fn->name);
        }
        for (uint32_t b = 0u; b < fn->block_count && ok; b++) {
            if (fn->blocks[b].addr_sym.ptr != NULL) {
                ok = tu_add_rename(&ren, interner, tu_idx, fn->blocks[b].addr_sym);
            }
        }
    }
    if (!ok) { tu_rename_map_free(&ren); return false; }

    /* Apply renames across rodata, globals, data relocs, funcs, blocks, and instructions */
    for (ZeusIrData *d = tu->rodata; d != NULL; d = d->next) {
        d->name = tu_lookup_rename(&ren, d->name);
        for (ZeusIrDataReloc *r = d->relocs; r != NULL; r = r->next) {
            r->sym = tu_lookup_rename(&ren, r->sym);
        }
    }
    for (ZeusIrData *d = tu->globals; d != NULL; d = d->next) {
        d->name = tu_lookup_rename(&ren, d->name);
        for (ZeusIrDataReloc *r = d->relocs; r != NULL; r = r->next) {
            r->sym = tu_lookup_rename(&ren, r->sym);
        }
    }
    for (ZeusIrFunc *fn = tu->funcs; fn != NULL; fn = fn->next) {
        fn->name = tu_lookup_rename(&ren, fn->name);
        for (uint32_t b = 0u; b < fn->block_count; b++) {
            if (fn->blocks[b].addr_sym.ptr != NULL) {
                fn->blocks[b].addr_sym = tu_lookup_rename(&ren, fn->blocks[b].addr_sym);
            }
        }
        for (uint32_t i = 0u; i < fn->inst_count; i++) {
            ZeusIrInst *ins = &fn->insts[i];
            if (ins->op == IR_CALL || ins->op == IR_SYM_ADDR ||
                ins->op == IR_GLOBAL_ADDR || ins->op == IR_TLS_ADDR) {
                ins->sym = tu_lookup_rename(&ren, ins->sym);
            }
        }
    }
    tu_rename_map_free(&ren);

    /* Append rodata */
    while (tu->rodata != NULL) {
        ZeusIrData *d = tu->rodata;
        tu->rodata = d->next;
        d->next = NULL;
        if (merged->rodata_tail != NULL) { merged->rodata_tail->next = d; }
        else { merged->rodata = d; }
        merged->rodata_tail = d;
        merged->rodata_count++;
    }
    tu->rodata_tail = NULL;

    /* Merge globals (O(1) deduplication of non-static declarations & tentative definitions) */
    while (tu->globals != NULL) {
        ZeusIrData *d = tu->globals;
        tu->globals = d->next;
        d->next = NULL;
        ZeusIrData *ex = !d->is_static ? (ZeusIrData *)tu_ptr_map_get(&ms->globals, d->name.ptr) : NULL;
        if (ex != NULL) {
            if ((!ex->is_defined && d->is_defined) ||
                (ex->is_defined && d->is_defined && ex->bytes == NULL && d->bytes != NULL) ||
                (ex->is_weak && !d->is_weak && d->is_defined)) {
                ex->bytes = d->bytes;
                ex->len = d->len;
                ex->align = d->align;
                ex->is_defined = d->is_defined;
                ex->is_rodata = d->is_rodata;
                ex->is_weak = d->is_weak;
                ex->relocs = d->relocs;
            }
        } else {
            if (!d->is_static && !tu_ptr_map_put(&ms->globals, d->name.ptr, d)) {
                return false;
            }
            if (merged->globals_tail != NULL) { merged->globals_tail->next = d; }
            else { merged->globals = d; }
            merged->globals_tail = d;
            merged->global_count++;
        }
    }
    tu->globals_tail = NULL;

    /* Merge functions (O(1) deduplication of extern declarations & weak definitions) */
    while (tu->funcs != NULL) {
        ZeusIrFunc *fn = tu->funcs;
        tu->funcs = fn->next;
        fn->next = NULL;
        ZeusIrFunc *ex = !fn->is_static ? (ZeusIrFunc *)tu_ptr_map_get(&ms->funcs, fn->name.ptr) : NULL;
        if (ex != NULL) {
            /* Preserve WASM import/export attributes across declarations & definitions in multi-TU builds */
            ZeusStr exp_name = fn->wasm_export_name.ptr != NULL ? fn->wasm_export_name : ex->wasm_export_name;
            ZeusStr imp_mod = fn->wasm_import_module.ptr != NULL ? fn->wasm_import_module : ex->wasm_import_module;
            ZeusStr imp_name = fn->wasm_import_name.ptr != NULL ? fn->wasm_import_name : ex->wasm_import_name;
            bool replace = (!ex->is_defined && fn->is_defined) ||
                           (ex->is_defined && ex->is_weak && fn->is_defined && !fn->is_weak);
            if (replace) {
                ZeusIrFunc *saved_next = ex->next;
                ir_func_free_arrays(ex);
                *ex = *fn;
                ex->next = saved_next;
                ex->wasm_export_name = exp_name;
                ex->wasm_import_module = imp_mod;
                ex->wasm_import_name = imp_name;
            } else {
                ex->wasm_export_name = exp_name;
                ex->wasm_import_module = imp_mod;
                ex->wasm_import_name = imp_name;
                ir_func_free_arrays(fn);
            }
        } else {
            if (!fn->is_static && !tu_ptr_map_put(&ms->funcs, fn->name.ptr, fn)) {
                ir_func_free_arrays(fn);
                return false;
            }
            if (merged->funcs_tail != NULL) { merged->funcs_tail->next = fn; }
            else { merged->funcs = fn; }
            merged->funcs_tail = fn;
            merged->func_count++;
        }
    }
    tu->funcs_tail = NULL;
    return true;
}

#if !defined(ZEUS_INTERP_ONLY)
ZeusStatus zeus_compile_files(ZeusContext *ctx, const char *const *paths, size_t count) {
    if (ctx == NULL || paths == NULL || count == 0u) {
        return ZEUS_ERR_INVALID_ARG;
    }
    if (count == 1u) {
        return zeus_compile_file(ctx, paths[0]);
    }

    clear_last_interp(ctx);
    if (ctx->has_obj) {
        zeus_obj_free(&ctx->obj);
        ctx->has_obj = false;
    }
    if (ctx->has_jit) {
        zeus_jit_free(&ctx->jit);
        ctx->has_jit = false;
    }
    zeus_arena_reset(&ctx->func_arena);

    bool safec_on = (ctx->safec_flags & ZEUS_SAFEC_ENABLE) != 0u;
    if (safec_on && ctx->syntax_only && ctx->safec_bounds_mode == ZEUS_SAFEC_BOUNDS_DEFAULT) {
        ZeusSourceLoc loc = {paths[0], 1u, 1u, 0u, 0u};
        zeus_diag_emit(&ctx->diags, ZEUS_DIAG_ERROR, loc,
                      "[SC0093] -fsyntax-only with -fsafe-c requires explicit -fsafe-c-bounds=proven or -fsafe-c-bounds=runtime");
        zeus_diag_emit(&ctx->diags, ZEUS_DIAG_NOTE, loc,
                      "specify -fsafe-c-bounds=proven to verify bounds statically, or -fsafe-c-bounds=runtime if building with runtime checks");
        return ZEUS_ERR_COMPILE;
    }

    ZeusIrModule merged;
    memset(&merged, 0, sizeof(merged));
    merged.target = ctx->target;
    IrMergeState merge_st;
    ir_merge_state_init(&merge_st);

    for (size_t ti = 0u; ti < count; ti++) {
        const char *path = paths[ti];
        if (path == NULL || path[0] == '\0') {
            ir_merge_state_free(&merge_st);
            zeus_ir_module_free(&merged);
            return ZEUS_ERR_INVALID_ARG;
        }
        FILE *fp = fopen(path, "rb");
        if (fp == NULL) {
            ZeusSourceLoc loc = {path, 0u, 0u, 0u, 0u};
            zeus_diag_emitf(&ctx->diags, ZEUS_DIAG_ERROR, loc, "cannot open input file '%s'", path);
            ir_merge_state_free(&merge_st);
            zeus_ir_module_free(&merged);
            return ZEUS_ERR_IO;
        }
        if (fseek(fp, 0, SEEK_END) != 0) {
            fclose(fp); ir_merge_state_free(&merge_st); zeus_ir_module_free(&merged); return ZEUS_ERR_IO;
        }
        long fsz = ftell(fp);
        if (fsz < 0 || fseek(fp, 0, SEEK_SET) != 0) {
            fclose(fp); ir_merge_state_free(&merge_st); zeus_ir_module_free(&merged); return ZEUS_ERR_IO;
        }
        size_t len = (size_t)fsz;
        char *buf = (char *)malloc(len + 1u);
        if (buf == NULL) {
            fclose(fp); ir_merge_state_free(&merge_st); zeus_ir_module_free(&merged); return ZEUS_ERR_OUT_OF_MEMORY;
        }
        if (len > 0u && fread(buf, 1u, len, fp) != len) {
            free(buf); fclose(fp); ir_merge_state_free(&merge_st); zeus_ir_module_free(&merged); return ZEUS_ERR_IO;
        }
        buf[len] = '\0';
        fclose(fp);

        ZeusArena cpp_arena;
        zeus_arena_init(&cpp_arena, 256u * 1024u);
        ZeusCppOptions copts;
        build_cpp_options(ctx, &cpp_arena, &copts);

        ZeusTokenList tokens;
        bool pp_ok = zeus_preprocess(path, buf, len, ctx->target, &copts,
                                    &cpp_arena, &ctx->interner, &ctx->diags, &tokens);
        for (uint32_t fi = 0u; fi < tokens.file_count; fi++) {
            if (tokens.files[fi] != NULL) {
                tokens.files[fi] = zeus_intern(&ctx->interner, tokens.files[fi]).ptr;
            }
        }
        zeus_arena_free(&cpp_arena);
        free(buf);
        if (!pp_ok) {
            zeus_token_list_free(&tokens);
            ir_merge_state_free(&merge_st);
            zeus_ir_module_free(&merged);
            return ZEUS_ERR_COMPILE;
        }

        bool c23_mode = (ctx->std_version == ZEUS_STD_C23);
        ZeusProgram prog;
        bool parse_ok = zeus_parse_std(&tokens, ctx->target, &ctx->func_arena, &ctx->interner,
                                      &ctx->diags, safec_on, c23_mode, &prog);
        zeus_token_list_free(&tokens);
        if (!parse_ok) {
            ir_merge_state_free(&merge_st);
            zeus_ir_module_free(&merged);
            return ZEUS_ERR_COMPILE;
        }
        if (safec_on &&
            !zeus_safec_check_program(&prog, ctx->target, &ctx->func_arena, &ctx->interner,
                                     &ctx->diags,
                                     ctx->safec_flags | ((ctx->sandbox_flags & ZEUS_SANDBOX_FORBID_UNSAFE) != 0u ? ZEUS_SAFEC_FORBID_UNSAFE : 0u),
                                     ctx->safec_bounds_mode, ctx->dump_flags,
                                     &ctx->safec_contracts)) {
            ir_merge_state_free(&merge_st);
            zeus_ir_module_free(&merged);
            return ZEUS_ERR_COMPILE;
        }

        if (ctx->syntax_only) {
            if (safec_on) {
                zeus_safec_emit_unused_unsafe_warnings(&prog, &ctx->diags, ctx->safec_flags);
                if (ctx->diags.error_count > 0u) {
                    ir_merge_state_free(&merge_st);
                    zeus_ir_module_free(&merged);
                    return ZEUS_ERR_COMPILE;
                }
            }
            zeus_arena_reset(&ctx->func_arena);
            continue;
        }

        ZeusIrModule tu_mod;
        if (!zeus_ir_build_ext(&prog, ctx->target, &ctx->func_arena, &ctx->interner, &ctx->diags,
                              ctx->emit_debug_info, ctx->safec_flags, ctx->ubsan_flags,
                              &ctx->safec_contracts, ctx->instrument_functions, &tu_mod)) {
            zeus_ir_module_free(&tu_mod);
            ir_merge_state_free(&merge_st);
            zeus_ir_module_free(&merged);
            return ZEUS_ERR_COMPILE;
        }
        if (safec_on) {
            zeus_safec_emit_unused_unsafe_warnings(&prog, &ctx->diags, ctx->safec_flags);
            if (ctx->diags.error_count > 0u) {
                zeus_ir_module_free(&tu_mod);
                ir_merge_state_free(&merge_st);
                zeus_ir_module_free(&merged);
                return ZEUS_ERR_COMPILE;
            }
            sc_contract_emit_ir(&tu_mod, &prog, ctx->target, &ctx->func_arena, &ctx->interner,
                                ctx->safec_flags);
        }
        if (merged.src_filename == NULL && tu_mod.src_filename != NULL) {
            merged.src_filename = tu_mod.src_filename;
        }
        merged.emit_debug_info = ctx->emit_debug_info;
        if (!ir_merge_tu(&merged, &tu_mod, ti, &ctx->interner, &merge_st)) {
            zeus_ir_module_free(&tu_mod);
            ir_merge_state_free(&merge_st);
            zeus_ir_module_free(&merged);
            return ZEUS_ERR_OUT_OF_MEMORY;
        }
    }
    ir_merge_state_free(&merge_st);

    if (ctx->syntax_only) {
        zeus_ir_module_free(&merged);
        return ZEUS_OK;
    }

    if ((ctx->dump_flags & ZEUS_DUMP_IR) != 0u) {
        zeus_ir_dump(&merged, stderr);
    }
#if !defined(NDEBUG)
    bool should_verify = true;
#else
    bool should_verify = (ctx->dump_flags & ZEUS_VERIFY_IR) != 0u;
#endif
    if (should_verify && !zeus_ir_verify(&merged, &ctx->diags)) {
        zeus_ir_module_free(&merged);
        return ZEUS_ERR_COMPILE;
    }

    merged.target_features = ctx->target_features;
    if (ctx->opt_level >= ZEUS_OPT_O1) {
        ZeusOptConfig ocfg;
        build_opt_config(ctx, &ocfg);
        if (!zeus_opt_module_ex(&merged, ctx->opt_level, should_verify, &ocfg, &ctx->diags)) {
            zeus_ir_module_free(&merged);
            return ZEUS_ERR_COMPILE;
        }
        if ((ctx->dump_flags & ZEUS_DUMP_IR_OPT) != 0u) {
            zeus_ir_dump(&merged, stderr);
        }
    } else if (safec_on) {
        zeus_ir_check_always_traps(&merged, &ctx->diags);
        if (ctx->diags.error_count > 0u) {
            zeus_ir_module_free(&merged);
            return ZEUS_ERR_COMPILE;
        }
    }

    zeus_obj_init(&ctx->obj, ctx->target);
    ctx->obj.emit_debug_info = ctx->emit_debug_info;
    ctx->obj.target_features = ctx->target_features;
    ctx->obj.verify_ir = should_verify;
    ctx->obj.debug_filename = merged.src_filename;
    apply_default_vis_ir(ctx, &merged);
    if (ctx->lto_enabled &&
        !zeus_ir_bc_encode(&merged, &ctx->obj.lto_ir, &ctx->diags)) {
        zeus_ir_module_free(&merged);
        zeus_obj_free(&ctx->obj);
        return ZEUS_ERR_COMPILE;
    }
    bool cg_ok = false;
    if (ctx->target->arch == ZEUS_ARCH_ARM64) {
        cg_ok = zeus_arm64_codegen(&merged, ctx->opt_level, &ctx->diags, &ctx->obj);
    } else if (zeus_arch_is_wasm(ctx->target->arch)) {
        cg_ok = run_wasm_codegen_ctx(ctx, &merged);
    } else if (ctx->target->arch == ZEUS_ARCH_X86_64) {
        cg_ok = zeus_x86_64_codegen(&merged, ctx->opt_level, &ctx->diags, &ctx->obj);
    } else if (ctx->target->arch == ZEUS_ARCH_RISCV64) {
        cg_ok = zeus_rv64_codegen(&merged, ctx->opt_level, &ctx->diags, &ctx->obj);
    } else {
        zeus_ir_module_free(&merged);
        zeus_obj_free(&ctx->obj);
        return ZEUS_ERR_UNSUPPORTED;
    }
    zeus_ir_module_free(&merged);
    if (!cg_ok) {
        zeus_obj_free(&ctx->obj);
        return ZEUS_ERR_COMPILE;
    }
    apply_default_vis_obj(ctx, &ctx->obj);
    ctx->has_obj = true;
    free(ctx->last_interp_src_heap);
    ctx->last_interp_src_heap = NULL;
    ctx->last_interp_src = NULL;
    ctx->last_interp_src_len = 0u;
    free(ctx->last_interp_files);
    ctx->last_interp_files = (const char **)malloc(count * sizeof(const char *));
    ctx->last_interp_file_count = 0u;
    if (ctx->last_interp_files != NULL) {
        for (size_t i = 0u; i < count; i++) {
            ctx->last_interp_files[i] = zeus_arena_strdup(&ctx->session_arena, paths[i]);
        }
        ctx->last_interp_file_count = count;
    }
    if ((ctx->dump_flags & ZEUS_DUMP_ASM) != 0u) {
        zeus_obj_dump(&ctx->obj, stderr);
    }
    return ZEUS_OK;
}

ZeusStatus zeus_emit_object_file(ZeusContext *ctx, const char *out_path) {
    if (ctx == NULL || out_path == NULL || out_path[0] == '\0') {
        return ZEUS_ERR_INVALID_ARG;
    }
    if (!ctx->has_obj) {
        ZeusSourceLoc loc = {out_path, 0u, 0u, 0u, 0u};
        zeus_diag_emit(&ctx->diags, ZEUS_DIAG_ERROR, loc, "no compiled module to emit");
        return ZEUS_ERR_COMPILE;
    }
    /* No-emit fast-path for `-o /dev/null` (and `NUL` on Windows) */
    if (zeus_is_dev_null_out(out_path)) {
        return ZEUS_OK;
    }
    uint64_t t_em = ctx->timings_enabled ? zeus_now_us() : 0u;
    ZeusStatus st = ZEUS_ERR_UNSUPPORTED;
    const ZeusTarget *obj_target = ctx->obj.target != NULL ? ctx->obj.target : ctx->target;
    if (obj_target->obj_format == ZEUS_OBJ_MACHO) {
        st = zeus_emit_macho(&ctx->obj, out_path, &ctx->diags) ? ZEUS_OK : ZEUS_ERR_IO;
    } else if (obj_target->obj_format == ZEUS_OBJ_ELF) {
        st = zeus_emit_elf(&ctx->obj, out_path, &ctx->diags) ? ZEUS_OK : ZEUS_ERR_IO;
    } else if (obj_target->obj_format == ZEUS_OBJ_COFF) {
        st = zeus_emit_coff(&ctx->obj, out_path, &ctx->diags) ? ZEUS_OK : ZEUS_ERR_IO;
    } else if (obj_target->obj_format == ZEUS_OBJ_WASM) {
        FILE *fp = fopen(out_path, "wb");
        if (fp == NULL) {
            ZeusSourceLoc loc = {out_path, 0u, 0u, 0u, 0u};
            zeus_diag_emitf(&ctx->diags, ZEUS_DIAG_ERROR, loc,
                           "failed opening '%s' for wasm emission", out_path);
            st = ZEUS_ERR_IO;
        } else {
            bool w_ok = (ctx->obj.text.len == 0u) ||
                        (fwrite(ctx->obj.text.data, 1u, ctx->obj.text.len, fp) == ctx->obj.text.len);
            if (fclose(fp) != 0) { w_ok = false; }
            st = w_ok ? ZEUS_OK : ZEUS_ERR_IO;
        }
    } else {
        ZeusSourceLoc loc = {out_path, 0u, 0u, 0u, 0u};
        zeus_diag_emitf(&ctx->diags, ZEUS_DIAG_ERROR, loc,
                       "object emission for target '%s' is scheduled for M5/M7/M8",
                       obj_target->name);
    }
    if (ctx->timings_enabled) { zeus_add_elapsed(&ctx->timings.emit_us, t_em); }
    return st;
}

ZeusStatus zeus_link_output(ZeusContext *ctx, const char *out_path,
                          const char *const *input_paths, size_t input_path_count,
                          const char *const *extra_libs, size_t extra_lib_count,
                          uint32_t link_flags) {
    if (ctx == NULL || out_path == NULL || out_path[0] == '\0') {
        return ZEUS_ERR_INVALID_ARG;
    }
    uint64_t t_lk = ctx->timings_enabled ? zeus_now_us() : 0u;
    if (ctx->target->kind == ZEUS_TARGET_ARM64_DARWIN ||
        ctx->target->kind == ZEUS_TARGET_X86_64_DARWIN) {
        const ZeusObjImage *in_mem[1];
        size_t in_mem_count = 0u;
        if (ctx->has_obj) {
            in_mem[0] = &ctx->obj;
            in_mem_count = 1u;
        }
        ZeusMachoLinkOptions lopts;
        memset(&lopts, 0, sizeof(lopts));
        lopts.out_path = out_path;
        lopts.input_paths = input_paths;
        lopts.input_path_count = input_path_count;
        lopts.in_mem_objs = in_mem_count > 0u ? in_mem : NULL;
        lopts.in_mem_obj_count = in_mem_count;
        lopts.extra_dylibs = extra_libs;
        lopts.extra_dylib_count = extra_lib_count;
        lopts.install_name = ctx->install_name;
        lopts.sysroot_dir = ctx->sysroot_dir;
        lopts.entitlements_xml = ctx->entitlements_xml;
        lopts.entitlements_len = ctx->entitlements_len;
        lopts.is_x86_64 = (ctx->target->kind == ZEUS_TARGET_X86_64_DARWIN);
        lopts.is_dylib = (link_flags & ZEUS_LINK_SHARED) != 0u;
        lopts.gc_sections = (link_flags & ZEUS_LINK_GC_SECTIONS) != 0u;
        const char **rp_arr = NULL;
        size_t rp_cnt = 0u;
        for (const ZeusIncludePath *p = ctx->rpath_head; p != NULL; p = p->next) { rp_cnt++; }
        if (rp_cnt > 0u) {
            rp_arr = (const char **)malloc(rp_cnt * sizeof(const char *));
            if (rp_arr == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
            size_t k = 0u;
            for (const ZeusIncludePath *p = ctx->rpath_head; p != NULL; p = p->next) { rp_arr[k++] = p->path; }
            lopts.rpaths = rp_arr;
            lopts.rpath_count = rp_cnt;
        }
        bool lok = zeus_link_macho(&lopts, &ctx->diags);
        free(rp_arr);
        if (ctx->timings_enabled) { zeus_add_elapsed(&ctx->timings.link_us, t_lk); }
        return lok ? ZEUS_OK : ZEUS_ERR_LINK;
    }
    if (ctx->target->kind == ZEUS_TARGET_ARM64_LINUX ||
        ctx->target->kind == ZEUS_TARGET_X86_64_LINUX ||
        ctx->target->kind == ZEUS_TARGET_RISCV64_LINUX) {
        const ZeusObjImage *in_mem[1];
        size_t in_mem_count = 0u;
        if (ctx->has_obj) {
            in_mem[0] = &ctx->obj;
            in_mem_count = 1u;
        }
        ZeusElfLinkOptions lopts;
        memset(&lopts, 0, sizeof(lopts));
        lopts.out_path = out_path;
        lopts.input_paths = input_paths;
        lopts.input_path_count = input_path_count;
        lopts.in_mem_objs = in_mem_count > 0u ? in_mem : NULL;
        lopts.in_mem_obj_count = in_mem_count;
        lopts.extra_libs = extra_libs;
        lopts.extra_lib_count = extra_lib_count;
        lopts.is_x86_64 = (ctx->target->kind == ZEUS_TARGET_X86_64_LINUX);
        lopts.is_riscv64 = (ctx->target->kind == ZEUS_TARGET_RISCV64_LINUX);
        lopts.is_shared = (link_flags & ZEUS_LINK_SHARED) != 0u;
        lopts.is_static = (link_flags & ZEUS_LINK_STATIC) != 0u;
        lopts.gc_sections = (link_flags & ZEUS_LINK_GC_SECTIONS) != 0u;
        lopts.export_dynamic = (link_flags & ZEUS_LINK_EXPORT_DYNAMIC) != 0u;
        bool lok = zeus_link_elf(&lopts, &ctx->diags);
        if (ctx->timings_enabled) { zeus_add_elapsed(&ctx->timings.link_us, t_lk); }
        return lok ? ZEUS_OK : ZEUS_ERR_LINK;
    }
    if (ctx->target->kind == ZEUS_TARGET_ARM64_WINDOWS ||
        ctx->target->kind == ZEUS_TARGET_X86_64_WINDOWS) {
        const ZeusObjImage *in_mem[1];
        size_t in_mem_count = 0u;
        if (ctx->has_obj) {
            in_mem[0] = &ctx->obj;
            in_mem_count = 1u;
        }
        ZeusPeLinkOptions lopts;
        memset(&lopts, 0, sizeof(lopts));
        lopts.out_path = out_path;
        lopts.input_paths = input_paths;
        lopts.input_path_count = input_path_count;
        lopts.in_mem_objs = in_mem_count > 0u ? in_mem : NULL;
        lopts.in_mem_obj_count = in_mem_count;
        lopts.extra_dlls = extra_libs;
        lopts.extra_dll_count = extra_lib_count;
        lopts.out_implib = ctx->out_implib;
        lopts.is_x86_64 = (ctx->target->kind == ZEUS_TARGET_X86_64_WINDOWS);
        lopts.is_dll = (link_flags & ZEUS_LINK_SHARED) != 0u;
        lopts.gc_sections = (link_flags & ZEUS_LINK_GC_SECTIONS) != 0u;
        const char **lp_arr = NULL;
        size_t lp_cnt = 0u;
        for (const ZeusIncludePath *p = ctx->lib_path_head; p != NULL; p = p->next) { lp_cnt++; }
        if (lp_cnt > 0u) {
            lp_arr = (const char **)malloc(lp_cnt * sizeof(const char *));
            if (lp_arr == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
            size_t k = 0u;
            for (const ZeusIncludePath *p = ctx->lib_path_head; p != NULL; p = p->next) { lp_arr[k++] = p->path; }
            lopts.lib_paths = lp_arr;
            lopts.lib_path_count = lp_cnt;
        }
        bool lok = zeus_link_pe(&lopts, &ctx->diags);
        free(lp_arr);
        if (ctx->timings_enabled) { zeus_add_elapsed(&ctx->timings.link_us, t_lk); }
        return lok ? ZEUS_OK : ZEUS_ERR_LINK;
    }
    ZeusSourceLoc loc = {out_path, 0u, 0u, 0u, 0u};
    zeus_diag_emitf(&ctx->diags, ZEUS_DIAG_ERROR, loc,
                   "built-in native linking is not yet implemented for target '%s'",
                   ctx->target->name);
    return ZEUS_ERR_UNSUPPORTED;
}

ZeusStatus zeus_link_executable(ZeusContext *ctx, const char *out_path,
                              const char *const *input_paths, size_t input_path_count,
                              const char *const *extra_dylibs, size_t extra_dylib_count) {
    return zeus_link_output(ctx, out_path, input_paths, input_path_count,
                           extra_dylibs, extra_dylib_count, ZEUS_LINK_NONE);
}

ZeusStatus zeus_create_archive(ZeusContext *ctx, const char *out_path,
                             const char *const *member_paths, size_t member_count) {
    if (ctx == NULL || out_path == NULL || out_path[0] == '\0') {
        return ZEUS_ERR_INVALID_ARG;
    }
    ZeusArOptions aopts;
    memset(&aopts, 0, sizeof(aopts));
    aopts.out_path = out_path;
    aopts.member_paths = member_paths;
    aopts.member_count = member_count;
    aopts.style = ZEUS_AR_AUTO;
    aopts.write_symtab = true;
    return zeus_ar_create(&aopts, &ctx->diags) ? ZEUS_OK : ZEUS_ERR_LINK;
}
#else
ZeusStatus zeus_compile_files(ZeusContext *ctx, const char *const *paths, size_t count) {
    (void)ctx; (void)paths; (void)count;
    return ZEUS_ERR_UNSUPPORTED;
}
ZeusStatus zeus_emit_object_file(ZeusContext *ctx, const char *out_path) {
    (void)ctx; (void)out_path;
    return ZEUS_ERR_UNSUPPORTED;
}
ZeusStatus zeus_link_output(ZeusContext *ctx, const char *out_path,
                          const char *const *input_paths, size_t input_path_count,
                          const char *const *extra_libs, size_t extra_lib_count,
                          uint32_t link_flags) {
    (void)ctx; (void)out_path; (void)input_paths; (void)input_path_count;
    (void)extra_libs; (void)extra_lib_count; (void)link_flags;
    return ZEUS_ERR_UNSUPPORTED;
}
ZeusStatus zeus_link_executable(ZeusContext *ctx, const char *out_path,
                              const char *const *input_paths, size_t input_path_count,
                              const char *const *extra_dylibs, size_t extra_dylib_count) {
    (void)ctx; (void)out_path; (void)input_paths; (void)input_path_count;
    (void)extra_dylibs; (void)extra_dylib_count;
    return ZEUS_ERR_UNSUPPORTED;
}
ZeusStatus zeus_create_archive(ZeusContext *ctx, const char *out_path,
                             const char *const *member_paths, size_t member_count) {
    (void)ctx; (void)out_path; (void)member_paths; (void)member_count;
    return ZEUS_ERR_UNSUPPORTED;
}
#endif /* !ZEUS_INTERP_ONLY */

ZeusStatus zeus_add_string(ZeusContext *ctx, const char *filename, const char *src, size_t len) {
    if (ctx == NULL || src == NULL) {
        return ZEUS_ERR_INVALID_ARG;
    }
    const char *fname = filename != NULL ? filename : "<memory>";
    char *copy = (char *)zeus_arena_alloc(&ctx->session_arena, len + 1u);
    if (copy == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
    if (len > 0u) { memcpy(copy, src, len); }
    copy[len] = '\0';

    ZeusStagedUnit *u = ZEUS_ARENA_NEW(&ctx->session_arena, ZeusStagedUnit);
    if (u == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
    u->filename = zeus_intern(&ctx->interner, fname).ptr;
    u->src = copy;
    u->len = len;
    u->next = NULL;
    if (ctx->staged_tail != NULL) { ctx->staged_tail->next = u; }
    else { ctx->staged_head = u; }
    ctx->staged_tail = u;
    ctx->staged_count++;
    return ZEUS_OK;
}

ZeusStatus zeus_add_file(ZeusContext *ctx, const char *path) {
    if (ctx == NULL || path == NULL || path[0] == '\0') {
        return ZEUS_ERR_INVALID_ARG;
    }
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        ZeusSourceLoc loc = {path, 0u, 0u, 0u, 0u};
        zeus_diag_emitf(&ctx->diags, ZEUS_DIAG_ERROR, loc, "cannot open input file '%s'", path);
        return ZEUS_ERR_IO;
    }
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return ZEUS_ERR_IO; }
    long fsz = ftell(fp);
    if (fsz < 0 || fseek(fp, 0, SEEK_SET) != 0) { fclose(fp); return ZEUS_ERR_IO; }
    size_t len = (size_t)fsz;
    char *buf = (char *)malloc(len + 1u);
    if (buf == NULL) { fclose(fp); return ZEUS_ERR_OUT_OF_MEMORY; }
    if (len > 0u && fread(buf, 1u, len, fp) != len) {
        free(buf); fclose(fp); return ZEUS_ERR_IO;
    }
    buf[len] = '\0';
    fclose(fp);
    ZeusStatus st = zeus_add_string(ctx, path, buf, len);
    free(buf);
    return st;
}

#if !defined(ZEUS_INTERP_ONLY)
ZeusStatus zeus_compile_staged(ZeusContext *ctx) {
    if (ctx == NULL || ctx->staged_head == NULL) {
        return ZEUS_ERR_INVALID_ARG;
    }
    const ZeusStagedUnit *units = ctx->staged_head;
    size_t unit_count = ctx->staged_count;
    ctx->staged_head = NULL;
    ctx->staged_tail = NULL;
    ctx->staged_count = 0u;
    if (unit_count == 1u) {
        return zeus_compile_string(ctx, units->filename, units->src, units->len);
    }

    clear_last_interp(ctx);
    if (ctx->has_obj) {
        zeus_obj_free(&ctx->obj);
        ctx->has_obj = false;
    }
    if (ctx->has_jit) {
        zeus_jit_free(&ctx->jit);
        ctx->has_jit = false;
    }
    zeus_arena_reset(&ctx->func_arena);

    bool safec_on = (ctx->safec_flags & ZEUS_SAFEC_ENABLE) != 0u;
    if (safec_on && ctx->syntax_only && ctx->safec_bounds_mode == ZEUS_SAFEC_BOUNDS_DEFAULT) {
        ZeusSourceLoc loc = {units->filename, 1u, 1u, 0u, 0u};
        zeus_diag_emit(&ctx->diags, ZEUS_DIAG_ERROR, loc,
                      "[SC0093] -fsyntax-only with -fsafe-c requires explicit -fsafe-c-bounds=proven or -fsafe-c-bounds=runtime");
        zeus_diag_emit(&ctx->diags, ZEUS_DIAG_NOTE, loc,
                      "specify -fsafe-c-bounds=proven to verify bounds statically, or -fsafe-c-bounds=runtime if building with runtime checks");
        return ZEUS_ERR_COMPILE;
    }

    ZeusIrModule merged;
    memset(&merged, 0, sizeof(merged));
    merged.target = ctx->target;
    IrMergeState merge_st;
    ir_merge_state_init(&merge_st);

    size_t ti = 0u;
    for (const ZeusStagedUnit *u = units; u != NULL; u = u->next, ti++) {
        ZeusArena cpp_arena;
        zeus_arena_init(&cpp_arena, 256u * 1024u);
        ZeusCppOptions copts;
        build_cpp_options(ctx, &cpp_arena, &copts);

        ZeusTokenList tokens;
        bool pp_ok = zeus_preprocess(u->filename, u->src, u->len, ctx->target, &copts,
                                    &cpp_arena, &ctx->interner, &ctx->diags, &tokens);
        for (uint32_t fi = 0u; fi < tokens.file_count; fi++) {
            if (tokens.files[fi] != NULL) {
                tokens.files[fi] = zeus_intern(&ctx->interner, tokens.files[fi]).ptr;
            }
        }
        zeus_arena_free(&cpp_arena);
        if (!pp_ok) {
            zeus_token_list_free(&tokens);
            ir_merge_state_free(&merge_st);
            zeus_ir_module_free(&merged);
            return ZEUS_ERR_COMPILE;
        }

        bool c23_mode = (ctx->std_version == ZEUS_STD_C23);
        ZeusProgram prog;
        bool parse_ok = zeus_parse_std(&tokens, ctx->target, &ctx->func_arena, &ctx->interner,
                                      &ctx->diags, safec_on, c23_mode, &prog);
        zeus_token_list_free(&tokens);
        if (!parse_ok) {
            ir_merge_state_free(&merge_st);
            zeus_ir_module_free(&merged);
            return ZEUS_ERR_COMPILE;
        }
        if (safec_on &&
            !zeus_safec_check_program(&prog, ctx->target, &ctx->func_arena, &ctx->interner,
                                     &ctx->diags,
                                     ctx->safec_flags | ((ctx->sandbox_flags & ZEUS_SANDBOX_FORBID_UNSAFE) != 0u ? ZEUS_SAFEC_FORBID_UNSAFE : 0u),
                                     ctx->safec_bounds_mode, ctx->dump_flags,
                                     &ctx->safec_contracts)) {
            ir_merge_state_free(&merge_st);
            zeus_ir_module_free(&merged);
            return ZEUS_ERR_COMPILE;
        }

        if (ctx->syntax_only) {
            if (safec_on) {
                zeus_safec_emit_unused_unsafe_warnings(&prog, &ctx->diags, ctx->safec_flags);
                if (ctx->diags.error_count > 0u) {
                    ir_merge_state_free(&merge_st);
                    zeus_ir_module_free(&merged);
                    return ZEUS_ERR_COMPILE;
                }
            }
            zeus_arena_reset(&ctx->func_arena);
            continue;
        }

        ZeusIrModule tu_mod;
        if (!zeus_ir_build_ext(&prog, ctx->target, &ctx->func_arena, &ctx->interner, &ctx->diags,
                              ctx->emit_debug_info, ctx->safec_flags, ctx->ubsan_flags,
                              &ctx->safec_contracts, ctx->instrument_functions, &tu_mod)) {
            zeus_ir_module_free(&tu_mod);
            ir_merge_state_free(&merge_st);
            zeus_ir_module_free(&merged);
            return ZEUS_ERR_COMPILE;
        }
        if (safec_on) {
            zeus_safec_emit_unused_unsafe_warnings(&prog, &ctx->diags, ctx->safec_flags);
            if (ctx->diags.error_count > 0u) {
                zeus_ir_module_free(&tu_mod);
                ir_merge_state_free(&merge_st);
                zeus_ir_module_free(&merged);
                return ZEUS_ERR_COMPILE;
            }
            sc_contract_emit_ir(&tu_mod, &prog, ctx->target, &ctx->func_arena, &ctx->interner,
                                ctx->safec_flags);
        }
        if (merged.src_filename == NULL && u->filename != NULL) {
            merged.src_filename = u->filename;
        }
        merged.emit_debug_info = ctx->emit_debug_info;
        if (!ir_merge_tu(&merged, &tu_mod, ti, &ctx->interner, &merge_st)) {
            zeus_ir_module_free(&tu_mod);
            ir_merge_state_free(&merge_st);
            zeus_ir_module_free(&merged);
            return ZEUS_ERR_OUT_OF_MEMORY;
        }
    }
    ir_merge_state_free(&merge_st);

    if (ctx->syntax_only) {
        zeus_ir_module_free(&merged);
        return ZEUS_OK;
    }

    if ((ctx->dump_flags & ZEUS_DUMP_IR) != 0u) {
        zeus_ir_dump(&merged, stderr);
    }
#if !defined(NDEBUG)
    bool should_verify = true;
#else
    bool should_verify = (ctx->dump_flags & ZEUS_VERIFY_IR) != 0u;
#endif
    if (should_verify && !zeus_ir_verify(&merged, &ctx->diags)) {
        zeus_ir_module_free(&merged);
        return ZEUS_ERR_COMPILE;
    }
    merged.target_features = ctx->target_features;
    if (ctx->opt_level >= ZEUS_OPT_O1) {
        ZeusOptConfig ocfg;
        build_opt_config(ctx, &ocfg);
        if (!zeus_opt_module_ex(&merged, ctx->opt_level, should_verify, &ocfg, &ctx->diags)) {
            zeus_ir_module_free(&merged);
            return ZEUS_ERR_COMPILE;
        }
        if ((ctx->dump_flags & ZEUS_DUMP_IR_OPT) != 0u) {
            zeus_ir_dump(&merged, stderr);
        }
    } else if (safec_on) {
        zeus_ir_check_always_traps(&merged, &ctx->diags);
        if (ctx->diags.error_count > 0u) {
            zeus_ir_module_free(&merged);
            return ZEUS_ERR_COMPILE;
        }
    }

    zeus_obj_init(&ctx->obj, ctx->target);
    ctx->obj.emit_debug_info = ctx->emit_debug_info;
    ctx->obj.target_features = ctx->target_features;
    ctx->obj.verify_ir = should_verify;
    ctx->obj.debug_filename = merged.src_filename;
    apply_default_vis_ir(ctx, &merged);
    if (ctx->lto_enabled &&
        !zeus_ir_bc_encode(&merged, &ctx->obj.lto_ir, &ctx->diags)) {
        zeus_ir_module_free(&merged);
        zeus_obj_free(&ctx->obj);
        return ZEUS_ERR_COMPILE;
    }
    bool cg_ok = false;
    if (ctx->target->arch == ZEUS_ARCH_ARM64) {
        cg_ok = zeus_arm64_codegen(&merged, ctx->opt_level, &ctx->diags, &ctx->obj);
    } else if (zeus_arch_is_wasm(ctx->target->arch)) {
        cg_ok = run_wasm_codegen_ctx(ctx, &merged);
    } else if (ctx->target->arch == ZEUS_ARCH_X86_64) {
        cg_ok = zeus_x86_64_codegen(&merged, ctx->opt_level, &ctx->diags, &ctx->obj);
    } else if (ctx->target->arch == ZEUS_ARCH_RISCV64) {
        cg_ok = zeus_rv64_codegen(&merged, ctx->opt_level, &ctx->diags, &ctx->obj);
    } else {
        zeus_ir_module_free(&merged);
        zeus_obj_free(&ctx->obj);
        return ZEUS_ERR_UNSUPPORTED;
    }
    zeus_ir_module_free(&merged);
    if (!cg_ok) {
        zeus_obj_free(&ctx->obj);
        return ZEUS_ERR_COMPILE;
    }
    apply_default_vis_obj(ctx, &ctx->obj);
    ctx->has_obj = true;
    if ((ctx->dump_flags & ZEUS_DUMP_ASM) != 0u) {
        zeus_obj_dump(&ctx->obj, stderr);
    }
    return ZEUS_OK;
}

ZeusStatus zeus_jit_finalize(ZeusContext *ctx) {
    if (ctx == NULL) {
        return ZEUS_ERR_INVALID_ARG;
    }
    if (!ctx->has_obj && ctx->staged_head != NULL) {
        ZeusStatus st = zeus_compile_staged(ctx);
        if (st != ZEUS_OK) { return st; }
    }
    if (!ctx->has_obj) {
        ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
        zeus_diag_emit(&ctx->diags, ZEUS_DIAG_ERROR, loc, "no compiled module to JIT-finalize");
        return ZEUS_ERR_JIT;
    }
    if (!zeus_jit_load(&ctx->jit, &ctx->obj, lookup_host_sym_cb, ctx, &ctx->diags)) {
        return ZEUS_ERR_JIT;
    }
    ctx->has_jit = true;
    return ZEUS_OK;
}

static void jit_call_void_fn(void *ptr) {
    typedef void (*VoidFn)(void);
    VoidFn fn = NULL;
    uintptr_t addr = (uintptr_t)ptr;
    memcpy(&fn, &addr, sizeof(fn));
    fn();
}

ZeusStatus zeus_jit_run_constructors(ZeusContext *ctx) {
    if (ctx == NULL || !ctx->has_jit || !ctx->has_obj) { return ZEUS_ERR_INVALID_ARG; }
    if (ctx->obj.init_count == 0u) { return ZEUS_OK; }
    ZeusObjInitEntry *ctors = (ZeusObjInitEntry *)malloc(sizeof(ZeusObjInitEntry) * ctx->obj.init_count);
    if (ctors == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
    uint32_t cnt = 0u;
    for (uint32_t i = 0u; i < ctx->obj.init_count; i++) {
        const ZeusObjInitEntry *e = &ctx->obj.inits[i];
        if (e->is_dtor || e->sym_idx >= ctx->obj.sym_count) { continue; }
        const char *sn = ctx->obj.syms[e->sym_idx].name.ptr;
        if (sn != NULL && strncmp(sn, "__zeus_dtor_reg_", 16u) == 0) { continue; }
        ctors[cnt++] = *e;
    }
    for (uint32_t i = 1u; i < cnt; i++) {
        ZeusObjInitEntry key = ctors[i];
        uint32_t j = i;
        while (j > 0u && ctors[j - 1u].priority > key.priority) {
            ctors[j] = ctors[j - 1u];
            j--;
        }
        ctors[j] = key;
    }
    for (uint32_t i = 0u; i < cnt; i++) {
        const ZeusObjSym *sym = &ctx->obj.syms[ctors[i].sym_idx];
        if (sym->is_defined && sym->section == ZEUS_SEC_TEXT &&
            ctx->jit.code_mem != NULL && sym->offset < ctx->jit.code_map_size) {
            jit_call_void_fn(ctx->jit.code_mem + sym->offset);
        }
    }
    free(ctors);
    return ZEUS_OK;
}

ZeusStatus zeus_jit_run_destructors(ZeusContext *ctx) {
    if (ctx == NULL || !ctx->has_jit || !ctx->has_obj) { return ZEUS_ERR_INVALID_ARG; }
    if (ctx->obj.init_count == 0u) { return ZEUS_OK; }
    ZeusObjInitEntry *dtors = (ZeusObjInitEntry *)malloc(sizeof(ZeusObjInitEntry) * ctx->obj.init_count);
    if (dtors == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
    uint32_t cnt = 0u;
    for (uint32_t i = 0u; i < ctx->obj.init_count; i++) {
        const ZeusObjInitEntry *e = &ctx->obj.inits[i];
        if (!e->is_dtor || e->sym_idx >= ctx->obj.sym_count) { continue; }
        dtors[cnt++] = *e;
    }
    for (uint32_t i = 1u; i < cnt; i++) {
        ZeusObjInitEntry key = dtors[i];
        uint32_t j = i;
        while (j > 0u && dtors[j - 1u].priority > key.priority) {
            dtors[j] = dtors[j - 1u];
            j--;
        }
        dtors[j] = key;
    }
    for (uint32_t i = cnt; i > 0u; i--) {
        const ZeusObjSym *sym = &ctx->obj.syms[dtors[i - 1u].sym_idx];
        if (sym->is_defined && sym->section == ZEUS_SEC_TEXT &&
            ctx->jit.code_mem != NULL && sym->offset < ctx->jit.code_map_size) {
            jit_call_void_fn(ctx->jit.code_mem + sym->offset);
        }
    }
    free(dtors);
    return ZEUS_OK;
}
#else
ZeusStatus zeus_compile_staged(ZeusContext *ctx) {
    (void)ctx;
    return ZEUS_ERR_UNSUPPORTED;
}
ZeusStatus zeus_jit_finalize(ZeusContext *ctx) {
    (void)ctx;
    return ZEUS_ERR_UNSUPPORTED;
}
ZeusStatus zeus_jit_run_constructors(ZeusContext *ctx) {
    (void)ctx;
    return ZEUS_ERR_UNSUPPORTED;
}
ZeusStatus zeus_jit_run_destructors(ZeusContext *ctx) {
    (void)ctx;
    return ZEUS_ERR_UNSUPPORTED;
}
#endif /* !ZEUS_INTERP_ONLY */

ZeusStatus zeus_preprocess_file(ZeusContext *ctx, const char *path, const char *out_path) {
    if (ctx == NULL || path == NULL || path[0] == '\0') {
        return ZEUS_ERR_INVALID_ARG;
    }
    char *buf = NULL;
    size_t len = 0u;
    if (strcmp(path, "-") == 0) {
        ZeusBuf inb;
        zeus_buf_init(&inb);
        uint8_t chunk[4096];
        for (;;) {
            size_t n = fread(chunk, 1u, sizeof(chunk), stdin);
            if (n > 0u && !zeus_buf_push_bytes(&inb, chunk, n)) {
                zeus_buf_free(&inb);
                return ZEUS_ERR_OUT_OF_MEMORY;
            }
            if (n < sizeof(chunk)) { break; }
        }
        if (!zeus_buf_push_u8(&inb, 0u)) { zeus_buf_free(&inb); return ZEUS_ERR_OUT_OF_MEMORY; }
        buf = (char *)inb.data;
        len = inb.len - 1u;
    } else {
        FILE *fp = fopen(path, "rb");
        if (fp == NULL) {
            ZeusSourceLoc loc = {path, 0u, 0u, 0u, 0u};
            zeus_diag_emitf(&ctx->diags, ZEUS_DIAG_ERROR, loc, "cannot open input file '%s'", path);
            return ZEUS_ERR_IO;
        }
        if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return ZEUS_ERR_IO; }
        long fsz = ftell(fp);
        if (fsz < 0 || fseek(fp, 0, SEEK_SET) != 0) { fclose(fp); return ZEUS_ERR_IO; }
        len = (size_t)fsz;
        buf = (char *)malloc(len + 1u);
        if (buf == NULL) { fclose(fp); return ZEUS_ERR_OUT_OF_MEMORY; }
        if (len > 0u && fread(buf, 1u, len, fp) != len) { free(buf); fclose(fp); return ZEUS_ERR_IO; }
        buf[len] = '\0';
        fclose(fp);
    }

    ctx->dep_head = NULL;
    ctx->dep_tail = NULL;
    ZeusArena cpp_arena;
    zeus_arena_init(&cpp_arena, len < 4096u ? (16u * 1024u) : (256u * 1024u));
    ZeusCppOptions copts;
    build_cpp_options(ctx, &cpp_arena, &copts);

    zeus_diag_register_source(&ctx->diags, strcmp(path, "-") == 0 ? "<stdin>" : path, buf, len);
    ZeusTokenList tokens;
    bool pp_ok = zeus_preprocess(strcmp(path, "-") == 0 ? "<stdin>" : path,
                                buf, len, ctx->target, &copts,
                                &cpp_arena, &ctx->interner, &ctx->diags, &tokens);
    zeus_diag_clear_sources(&ctx->diags);
    free(buf);
    if (!pp_ok) {
        zeus_token_list_free(&tokens);
        zeus_arena_free(&cpp_arena);
        return ZEUS_ERR_COMPILE;
    }

    if (out_path != NULL && out_path[0] == '\0') {
        /* Empty out_path means preprocess-only for -M/-MM dependency discovery (no stdout emit) */
        zeus_token_list_free(&tokens);
        zeus_arena_free(&cpp_arena);
        return ZEUS_OK;
    }

    FILE *out = stdout;
    if (out_path != NULL && strcmp(out_path, "-") != 0) {
        out = fopen(out_path, "wb");
        if (out == NULL) {
            zeus_token_list_free(&tokens);
            zeus_arena_free(&cpp_arena);
            ZeusSourceLoc loc = {out_path, 0u, 0u, 0u, 0u};
            zeus_diag_emitf(&ctx->diags, ZEUS_DIAG_ERROR, loc, "cannot open output file '%s'", out_path);
            return ZEUS_ERR_IO;
        }
    }
    bool w_ok = zeus_tokens_emit_preprocessed(&tokens, out);
    if (out != stdout && fclose(out) != 0) { w_ok = false; }
    zeus_token_list_free(&tokens);
    zeus_arena_free(&cpp_arena);
    return w_ok ? ZEUS_OK : ZEUS_ERR_IO;
}

static void emit_dep_escaped(FILE *fp, const char *s, bool quote_dollar) {
    for (; *s != '\0'; s++) {
        if (*s == '$' && quote_dollar) { fputs("$$", fp); continue; }
        if (*s == ' ' || *s == '\t' || *s == '#') { fputc('\\', fp); }
        fputc(*s, fp);
    }
}

ZeusStatus zeus_write_depfile_ex(const ZeusContext *ctx, const char *dep_path,
                               const char *const *targets, const bool *target_is_mq,
                               size_t target_count, const char *src_path,
                               bool emit_phony, bool skip_system_headers) {
    if (ctx == NULL || targets == NULL || target_count == 0u || src_path == NULL) {
        return ZEUS_ERR_INVALID_ARG;
    }
    bool to_stdout = (dep_path == NULL || dep_path[0] == '\0' || strcmp(dep_path, "-") == 0);
    FILE *fp = to_stdout ? stdout : fopen(dep_path, "wb");
    if (fp == NULL) { return ZEUS_ERR_IO; }
    for (size_t i = 0u; i < target_count; i++) {
        if (i > 0u) { fputc(' ', fp); }
        bool mq = (target_is_mq != NULL) && target_is_mq[i];
        emit_dep_escaped(fp, targets[i], mq);
    }
    fputs(": ", fp);
    emit_dep_escaped(fp, src_path, false);
    for (const ZeusIncludePath *p = ctx->dep_head; p != NULL; p = p->next) {
        if (skip_system_headers && p->is_system) { continue; }
        fputs(" \\\n  ", fp);
        emit_dep_escaped(fp, p->path, false);
    }
    fputc('\n', fp);
    if (emit_phony) {
        for (const ZeusIncludePath *p = ctx->dep_head; p != NULL; p = p->next) {
            if (skip_system_headers && p->is_system) { continue; }
            fputc('\n', fp);
            emit_dep_escaped(fp, p->path, false);
            fputs(":\n", fp);
        }
    }
    bool ok = (ferror(fp) == 0);
    if (!to_stdout && fclose(fp) != 0) { ok = false; }
    return ok ? ZEUS_OK : ZEUS_ERR_IO;
}

ZeusStatus zeus_write_depfile(const ZeusContext *ctx, const char *dep_path,
                            const char *target_name, const char *src_path, bool emit_phony) {
    if (target_name == NULL) { return ZEUS_ERR_INVALID_ARG; }
    const char *targets[1] = { target_name };
    bool mq[1] = { false };
    return zeus_write_depfile_ex(ctx, dep_path, targets, mq, 1u, src_path, emit_phony, false);
}

#if !defined(ZEUS_INTERP_ONLY)
static void fmt_arm64_insn(uint32_t w, uint64_t pc, char *buf, size_t cap) {
    uint32_t rd = w & 31u;
    uint32_t rn = (w >> 5) & 31u;
    uint32_t rm = (w >> 16) & 31u;
    const char *rp = ((w >> 31) != 0u) ? "x" : "w";
    if (w == 0xd65f03c0u) { (void)snprintf(buf, cap, "ret"); return; }
    if (w == 0xd503201fu) { (void)snprintf(buf, cap, "nop"); return; }
    if (w == 0xd5033f5fu) { (void)snprintf(buf, cap, "clrex"); return; }
    if (w == 0xd5033bbfu) { (void)snprintf(buf, cap, "dmb ish"); return; }
    if ((w & 0xfc000000u) == 0x14000000u || (w & 0xfc000000u) == 0x94000000u) {
        int32_t imm26 = (int32_t)(w << 6) >> 6;
        uint64_t tgt = (uint64_t)((int64_t)pc + (int64_t)imm26 * 4);
        (void)snprintf(buf, cap, "%s 0x%llx", ((w >> 31) != 0u) ? "bl" : "b", (unsigned long long)tgt);
        return;
    }
    if ((w & 0x7f800000u) == 0x52800000u) {
        uint32_t imm16 = (w >> 5) & 0xffffu;
        uint32_t hw = ((w >> 21) & 3u) * 16u;
        (void)snprintf(buf, cap, "movz %s%u, #0x%x, lsl #%u", rp, rd, imm16, hw);
        return;
    }
    if ((w & 0x7f800000u) == 0x11000000u) {
        uint32_t imm12 = (w >> 10) & 0xfffu;
        (void)snprintf(buf, cap, "add %s%u, %s%u, #0x%x", rp, rd, rp, rn, imm12);
        return;
    }
    if ((w & 0x7f800000u) == 0x51000000u) {
        uint32_t imm12 = (w >> 10) & 0xfffu;
        (void)snprintf(buf, cap, "sub %s%u, %s%u, #0x%x", rp, rd, rp, rn, imm12);
        return;
    }
    if ((w & 0x7fe0ffe0u) == 0x2a0003e0u) {
        (void)snprintf(buf, cap, "mov %s%u, %s%u", rp, rd, rp, rm);
        return;
    }
    if ((w & 0x7f20fc00u) == 0x0b000000u) {
        (void)snprintf(buf, cap, "add %s%u, %s%u, %s%u", rp, rd, rp, rn, rp, rm);
        return;
    }
    if ((w & 0x7f20fc00u) == 0x4b000000u) {
        (void)snprintf(buf, cap, "sub %s%u, %s%u, %s%u", rp, rd, rp, rn, rp, rm);
        return;
    }
    if ((w & 0x9f000000u) == 0x90000000u) {
        (void)snprintf(buf, cap, "adrp x%u, #0", rd);
        return;
    }
    (void)snprintf(buf, cap, ".word 0x%08x", w);
}

ZeusStatus zeus_emit_asm_file(ZeusContext *ctx, const char *out_path) {
    if (ctx == NULL || out_path == NULL || out_path[0] == '\0' || !ctx->has_obj) {
        return ZEUS_ERR_INVALID_ARG;
    }
    if (zeus_is_dev_null_out(out_path)) {
        return ZEUS_OK;
    }
    uint64_t t_em = ctx->timings_enabled ? zeus_now_us() : 0u;
    const ZeusObjImage *obj = &ctx->obj;
    FILE *fp = (strcmp(out_path, "-") == 0) ? stdout : fopen(out_path, "wb");
    if (fp == NULL) {
        ZeusSourceLoc loc = {out_path, 0u, 0u, 0u, 0u};
        zeus_diag_emitf(&ctx->diags, ZEUS_DIAG_ERROR, loc, "cannot open output file '%s'", out_path);
        return ZEUS_ERR_IO;
    }

    const char *pfx = obj->target->has_leading_underscore ? "_" : "";
    fprintf(fp, "# Generated by ZEUS %s (target: %s)\n", ZEUS_VERSION_STRING, obj->target->name);
    if (zeus_arch_is_wasm(obj->target->arch)) {
        fprintf(fp, "; %s binary module (%zu bytes)\n",
                obj->target->arch == ZEUS_ARCH_WASM64 ? "WASM64" : "WASM32", obj->text.len);
        for (size_t i = 0u; i < obj->text.len; i += 16u) {
            fprintf(fp, "  .byte ");
            for (size_t j = 0u; j < 16u && i + j < obj->text.len; j++) {
                if (j > 0u) { fputs(", ", fp); }
                fprintf(fp, "0x%02x", (unsigned)obj->text.data[i + j]);
            }
            fputc('\n', fp);
        }
    } else {
        fprintf(fp, ".text\n");
        for (uint32_t i = 0u; i < obj->sym_count; i++) {
            const ZeusObjSym *s = &obj->syms[i];
            if (s->is_defined && s->section == ZEUS_SEC_TEXT && s->is_global) {
                fprintf(fp, ".globl %s%s\n", pfx, s->name.ptr);
            }
        }
        if (obj->target->arch == ZEUS_ARCH_ARM64) {
            for (size_t off = 0u; off + 4u <= obj->text.len; off += 4u) {
                for (uint32_t i = 0u; i < obj->sym_count; i++) {
                    const ZeusObjSym *s = &obj->syms[i];
                    if (s->is_defined && s->section == ZEUS_SEC_TEXT && s->offset == off) {
                        fprintf(fp, "%s%s:\n", (s->name.ptr[0] == '.') ? "" : pfx, s->name.ptr);
                    }
                }
                uint32_t w = zeus_read_le32(obj->text.data + off);
                char ibuf[96];
                fmt_arm64_insn(w, (uint64_t)off, ibuf, sizeof(ibuf));
                fprintf(fp, "    %-32s // 0x%04zx: %08x", ibuf, off, w);
                for (uint32_t r = 0u; r < obj->reloc_count; r++) {
                    if (obj->relocs[r].section == ZEUS_SEC_TEXT && obj->relocs[r].offset == off &&
                        obj->relocs[r].sym_idx < obj->sym_count) {
                        fprintf(fp, "  [reloc %s]", obj->syms[obj->relocs[r].sym_idx].name.ptr);
                    }
                }
                fputc('\n', fp);
            }
        } else {
            for (size_t off = 0u; off < obj->text.len; ) {
                for (uint32_t i = 0u; i < obj->sym_count; i++) {
                    const ZeusObjSym *s = &obj->syms[i];
                    if (s->is_defined && s->section == ZEUS_SEC_TEXT && s->offset == off) {
                        fprintf(fp, "%s%s:\n", (s->name.ptr[0] == '.') ? "" : pfx, s->name.ptr);
                    }
                }
                size_t next_sym = obj->text.len;
                for (uint32_t i = 0u; i < obj->sym_count; i++) {
                    const ZeusObjSym *s = &obj->syms[i];
                    if (s->is_defined && s->section == ZEUS_SEC_TEXT &&
                        s->offset > off && s->offset < next_sym) {
                        next_sym = (size_t)s->offset;
                    }
                }
                size_t chunk = next_sym - off;
                if (chunk > 16u) { chunk = 16u; }
                fprintf(fp, "    .byte ");
                for (size_t j = 0u; j < chunk; j++) {
                    if (j > 0u) { fputs(", ", fp); }
                    fprintf(fp, "0x%02x", (unsigned)obj->text.data[off + j]);
                }
                fprintf(fp, "  # 0x%04zx\n", off);
                off += chunk;
            }
        }
        if (obj->rodata.len > 0u) {
            fprintf(fp, "\n.section .rodata\n");
            fprintf(fp, "# %zu bytes\n", obj->rodata.len);
        }
        if (obj->data.len > 0u) {
            fprintf(fp, "\n.data\n");
            for (uint32_t i = 0u; i < obj->sym_count; i++) {
                const ZeusObjSym *s = &obj->syms[i];
                if (s->is_defined && s->section == ZEUS_SEC_DATA && s->is_global) {
                    fprintf(fp, ".globl %s%s\n", pfx, s->name.ptr);
                }
            }
            fprintf(fp, "# %zu bytes\n", obj->data.len);
        }
        if (obj->bss_size > 0u) {
            fprintf(fp, "\n.bss\n# %llu bytes\n", (unsigned long long)obj->bss_size);
        }
    }

    bool ok = (ferror(fp) == 0);
    if (fp != stdout && fclose(fp) != 0) { ok = false; }
    if (ctx->timings_enabled) { zeus_add_elapsed(&ctx->timings.emit_us, t_em); }
    return ok ? ZEUS_OK : ZEUS_ERR_IO;
}

void *zeus_jit_get_symbol(const ZeusContext *ctx, const char *name) {
    if (ctx == NULL || name == NULL) {
        return NULL;
    }
    if (ctx->has_jit) {
        void *jit_sym = zeus_jit_lookup(&ctx->jit, name);
        if (jit_sym != NULL) {
            return jit_sym;
        }
    }
    for (const ZeusHostSymbol *cur = ctx->host_sym_head; cur != NULL; cur = cur->next) {
        if (strcmp(cur->name.ptr, name) == 0) {
            return cur->addr;
        }
    }
    return NULL;
}
#else
ZeusStatus zeus_emit_asm_file(ZeusContext *ctx, const char *out_path) {
    (void)ctx; (void)out_path;
    return ZEUS_ERR_UNSUPPORTED;
}
void *zeus_jit_get_symbol(const ZeusContext *ctx, const char *name) {
    (void)ctx; (void)name;
    return NULL;
}
#endif /* !ZEUS_INTERP_ONLY */

/* =========================================================================
 * iOS-Safe SSA-IR Bytecode Interpreter Public API (Zero MAP_JIT / PROT_EXEC)
 * ========================================================================= */

static void *interp_host_sym_cb(const char *name, void *userdata) {
    const ZeusContext *ctx = (const ZeusContext *)userdata;
    if (ctx == NULL || name == NULL) { return NULL; }
    for (const ZeusHostSymbol *cur = ctx->host_sym_head; cur != NULL; cur = cur->next) {
        if (strcmp(cur->name.ptr, name) == 0) {
            return cur->addr;
        }
    }
    return NULL;
}

static ZeusStatus build_ir_from_units(ZeusContext *ctx, const ZeusStagedUnit *units, ZeusIrModule *out_ir) {
    memset(out_ir, 0, sizeof(*out_ir));
    out_ir->target = ctx->target;
    zeus_arena_reset(&ctx->func_arena);

    bool safec_on = (ctx->safec_flags & ZEUS_SAFEC_ENABLE) != 0u;
    bool c23_mode = (ctx->std_version == ZEUS_STD_C23);
    IrMergeState merge_st;
    ir_merge_state_init(&merge_st);
    size_t ti = 0u;
    for (const ZeusStagedUnit *u = units; u != NULL; u = u->next, ti++) {
        ZeusArena cpp_arena;
        zeus_arena_init(&cpp_arena, u->len < 4096u ? (16u * 1024u) : (256u * 1024u));
        ZeusCppOptions copts;
        build_cpp_options(ctx, &cpp_arena, &copts);

        zeus_diag_register_source(&ctx->diags, u->filename, u->src, u->len);
        ZeusTokenList tokens;
        bool pp_ok = zeus_preprocess(u->filename, u->src, u->len, ctx->target, &copts,
                                    &cpp_arena, &ctx->interner, &ctx->diags, &tokens);
        for (uint32_t fi = 0u; fi < tokens.file_count; fi++) {
            if (tokens.files[fi] != NULL) {
                tokens.files[fi] = zeus_intern(&ctx->interner, tokens.files[fi]).ptr;
            }
        }
        zeus_arena_free(&cpp_arena);
        if (!pp_ok) {
            zeus_diag_clear_sources(&ctx->diags);
            zeus_token_list_free(&tokens);
            ir_merge_state_free(&merge_st);
            zeus_ir_module_free(out_ir);
            return ZEUS_ERR_COMPILE;
        }

        ZeusProgram prog;
        bool parse_ok = zeus_parse_std(&tokens, ctx->target, &ctx->func_arena, &ctx->interner,
                                      &ctx->diags, safec_on, c23_mode, &prog);
        zeus_token_list_free(&tokens);
        if (!parse_ok) {
            zeus_diag_clear_sources(&ctx->diags);
            ir_merge_state_free(&merge_st);
            zeus_ir_module_free(out_ir);
            return ZEUS_ERR_COMPILE;
        }
        if (safec_on &&
            !zeus_safec_check_program(&prog, ctx->target, &ctx->func_arena, &ctx->interner,
                                     &ctx->diags,
                                     ctx->safec_flags | ((ctx->sandbox_flags & ZEUS_SANDBOX_FORBID_UNSAFE) != 0u ? ZEUS_SAFEC_FORBID_UNSAFE : 0u),
                                     ctx->safec_bounds_mode, ctx->dump_flags,
                                     &ctx->safec_contracts)) {
            zeus_diag_clear_sources(&ctx->diags);
            ir_merge_state_free(&merge_st);
            zeus_ir_module_free(out_ir);
            return ZEUS_ERR_COMPILE;
        }

        ZeusIrModule tu_mod;
        if (!zeus_ir_build_ext(&prog, ctx->target, &ctx->func_arena, &ctx->interner, &ctx->diags,
                              ctx->emit_debug_info, ctx->safec_flags, ctx->ubsan_flags,
                              &ctx->safec_contracts, ctx->instrument_functions, &tu_mod)) {
            zeus_diag_clear_sources(&ctx->diags);
            zeus_ir_module_free(&tu_mod);
            ir_merge_state_free(&merge_st);
            zeus_ir_module_free(out_ir);
            return ZEUS_ERR_COMPILE;
        }
        if (safec_on) {
            zeus_safec_emit_unused_unsafe_warnings(&prog, &ctx->diags, ctx->safec_flags);
            if (ctx->diags.error_count > 0u) {
                zeus_diag_clear_sources(&ctx->diags);
                zeus_ir_module_free(&tu_mod);
                ir_merge_state_free(&merge_st);
                zeus_ir_module_free(out_ir);
                return ZEUS_ERR_COMPILE;
            }
            sc_contract_emit_ir(&tu_mod, &prog, ctx->target, &ctx->func_arena, &ctx->interner,
                                ctx->safec_flags);
        }
        zeus_diag_clear_sources(&ctx->diags);
        if (u->filename != NULL) {
            const char *interned_fn = zeus_intern(&ctx->interner, u->filename).ptr;
            tu_mod.src_filename = interned_fn;
            for (ZeusIrFunc *f = tu_mod.funcs; f != NULL; f = f->next) {
                if (f->is_defined && f->src_filename == NULL) {
                    f->src_filename = interned_fn;
                }
            }
            if (out_ir->src_filename == NULL) {
                out_ir->src_filename = interned_fn;
            }
        }
        if (ti == 0u && u->next == NULL) {
            *out_ir = tu_mod;
            break;
        }
        if (!ir_merge_tu(out_ir, &tu_mod, ti, &ctx->interner, &merge_st)) {
            zeus_ir_module_free(&tu_mod);
            ir_merge_state_free(&merge_st);
            zeus_ir_module_free(out_ir);
            return ZEUS_ERR_OUT_OF_MEMORY;
        }
    }
    ir_merge_state_free(&merge_st);

    if ((ctx->dump_flags & ZEUS_DUMP_IR) != 0u) {
        zeus_ir_dump(out_ir, stderr);
    }
#if !defined(NDEBUG)
    bool should_verify = true;
#else
    bool should_verify = (ctx->dump_flags & ZEUS_VERIFY_IR) != 0u;
#endif
    if (should_verify && !zeus_ir_verify(out_ir, &ctx->diags)) {
        zeus_ir_module_free(out_ir);
        return ZEUS_ERR_COMPILE;
    }
    /* Interpreter ZeusVmReg is fixed 16 bytes; keep vectorization at 128-bit in interp mode.
     * Also preserve distinct Safe C IR_TRAP (file:line, reason) entries for VM diagnostics. */
    out_ir->target_features = ctx->target_features & ~(uint32_t)ZEUS_FEAT_AVX2;
    out_ir->preserve_trap_info = true;
    if (ctx->opt_level >= ZEUS_OPT_O1) {
        ZeusOptConfig ocfg;
        build_opt_config(ctx, &ocfg);
        if (!zeus_opt_module_ex(out_ir, ctx->opt_level, should_verify, &ocfg, &ctx->diags)) {
            zeus_ir_module_free(out_ir);
            return ZEUS_ERR_COMPILE;
        }
        if ((ctx->dump_flags & ZEUS_DUMP_IR_OPT) != 0u) {
            zeus_ir_dump(out_ir, stderr);
        }
    } else if (safec_on) {
        zeus_ir_check_always_traps(out_ir, &ctx->diags);
        if (ctx->diags.error_count > 0u) {
            zeus_ir_module_free(out_ir);
            return ZEUS_ERR_COMPILE;
        }
    }
    return ZEUS_OK;
}

ZeusStatus zeus_interp_finalize(ZeusContext *ctx) {
    if (ctx == NULL) { return ZEUS_ERR_INVALID_ARG; }
    if (ctx->has_interp &&
        (ctx->interp.frame_top > 0u || ctx->interp.active_coro != NULL ||
         zeus_interp_vm_has_active_coro(&ctx->interp))) {
        ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
        zeus_diag_emit(&ctx->diags, ZEUS_DIAG_ERROR, loc,
                      "interpreter: cannot finalize while execution or coroutines are active");
        return ZEUS_ERR_INVALID_ARG;
    }

    /* Gather translation units from staged units, last compile_string, or last compile_file(s) */
    ZeusStagedUnit single_u;
    const ZeusStagedUnit *units = ctx->staged_head;
    bool loaded_files = false;
    if (units != NULL) {
        ctx->staged_head = NULL;
        ctx->staged_tail = NULL;
        ctx->staged_count = 0u;
    } else if (ctx->last_interp_src != NULL) {
        single_u.filename = ctx->last_interp_fname != NULL ? ctx->last_interp_fname : "<memory>";
        single_u.src = ctx->last_interp_src;
        single_u.len = ctx->last_interp_src_len;
        single_u.next = NULL;
        units = &single_u;
    } else if (ctx->last_interp_file_count > 0u && ctx->last_interp_files != NULL) {
        for (size_t i = 0u; i < ctx->last_interp_file_count; i++) {
            ZeusStatus ast = zeus_add_file(ctx, ctx->last_interp_files[i]);
            if (ast != ZEUS_OK) {
                ctx->staged_head = NULL;
                ctx->staged_tail = NULL;
                ctx->staged_count = 0u;
                return ast;
            }
        }
        units = ctx->staged_head;
        ctx->staged_head = NULL;
        ctx->staged_tail = NULL;
        ctx->staged_count = 0u;
        loaded_files = true;
    } else {
        ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
        zeus_diag_emit(&ctx->diags, ZEUS_DIAG_ERROR, loc,
                      "no source or compiled module to finalize for interpreter");
        return ZEUS_ERR_COMPILE;
    }
    (void)loaded_files;

    ZeusIrModule ir_mod;
    ZeusStatus st = build_ir_from_units(ctx, units, &ir_mod);
    if (st != ZEUS_OK) { return st; }

    if (ctx->has_interp) {
        zeus_interp_free(&ctx->interp);
        ctx->has_interp = false;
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
    bool lok = zeus_interp_lower_module(&ctx->interp, &ir_mod, interp_host_sym_cb, ctx, &ctx->diags);
    zeus_ir_module_free(&ir_mod);
    /* Reclaim temporary parse/IR/opt scratch arena immediately after bytecode lowering */
    zeus_arena_free(&ctx->func_arena);
    zeus_arena_init(&ctx->func_arena, 4u * 1024u);
    if (!lok) {
        return ZEUS_ERR_COMPILE;
    }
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
    ctx->interp.safec_enabled = (ctx->safec_flags & ZEUS_SAFEC_ENABLE) != 0u;
    ctx->interp.ubsan_enabled = (ctx->ubsan_flags != 0u);
    ctx->interp.steps_executed = 0u;
    ctx->has_interp = true;
    return ZEUS_OK;
}

void zeus_set_sandbox(ZeusContext *ctx, uint32_t sandbox_flags) {
    if (ctx == NULL) { return; }
    ctx->sandbox_flags = sandbox_flags;
    ctx->diags.no_fs_read =
        (sandbox_flags & (ZEUS_SANDBOX_NO_IO | ZEUS_SANDBOX_NO_FS_INCLUDES)) != 0u;
    if (ctx->has_interp) {
        ctx->interp.sandbox_flags = sandbox_flags;
    }
}

uint32_t zeus_get_sandbox(const ZeusContext *ctx) {
    return ctx != NULL ? ctx->sandbox_flags : ZEUS_SANDBOX_NONE;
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
    if (ctx == NULL || fn_name == NULL || !ctx->has_interp) {
        return ZEUS_INTERP_FN_INVALID;
    }
    return (ZeusInterpFn)zeus_interp_find_func(&ctx->interp, fn_name);
}

ZeusStatus zeus_interp_call_fn(ZeusContext *ctx, ZeusInterpFn fn,
                             const ZeusVal *args, size_t arg_count, ZeusVal *out_ret) {
    if (ctx == NULL || !ctx->has_interp || fn < 0) {
        return ZEUS_ERR_INVALID_ARG;
    }
    return zeus_interp_exec_func(&ctx->interp, (uint32_t)fn, args, arg_count, out_ret);
}

ZeusStatus zeus_interp_call(ZeusContext *ctx, const char *fn_name,
                          const ZeusVal *args, size_t arg_count, ZeusVal *out_ret) {
    if (ctx == NULL || fn_name == NULL || !ctx->has_interp) {
        return ZEUS_ERR_INVALID_ARG;
    }
    ZeusInterpFn fi = zeus_interp_get_fn(ctx, fn_name);
    if (fi < 0) {
        ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
        zeus_diag_emitf(&ctx->diags, ZEUS_DIAG_ERROR, loc,
                       "interpreter: function '%s' not found", fn_name);
        return ZEUS_ERR_JIT;
    }
    return zeus_interp_exec_func(&ctx->interp, (uint32_t)fi, args, arg_count, out_ret);
}

ZeusStatus zeus_interp_eval_i64(ZeusContext *ctx, const char *expr, int64_t *out_val) {
    if (ctx == NULL || expr == NULL || expr[0] == '\0' || out_val == NULL) {
        return ZEUS_ERR_INVALID_ARG;
    }
    size_t elen = strlen(expr);
    static const char k_pre[] = "#include <stdint.h>\nint64_t __zeus_eval_expr(void) { return (int64_t)(";
    static const char k_suf[] = "); }\n";
    uint64_t total_u64 = 0u;
    if (!zeus_add_u64((uint64_t)elen, (uint64_t)(sizeof(k_pre) + sizeof(k_suf)), &total_u64) ||
        total_u64 > (uint64_t)SIZE_MAX) {
        return ZEUS_ERR_LIMIT;
    }
    char *wrapped = (char *)malloc((size_t)total_u64);
    if (wrapped == NULL) { return ZEUS_ERR_OUT_OF_MEMORY; }
    size_t pre_len = sizeof(k_pre) - 1u;
    size_t suf_len = sizeof(k_suf) - 1u;
    memcpy(wrapped, k_pre, pre_len);
    memcpy(wrapped + pre_len, expr, elen);
    memcpy(wrapped + pre_len + elen, k_suf, suf_len + 1u);

    ZeusStatus st = zeus_add_string(ctx, "<eval>", wrapped, pre_len + elen + suf_len);
    free(wrapped);
    if (st != ZEUS_OK) { return st; }

    st = zeus_interp_finalize(ctx);
    if (st != ZEUS_OK) { return st; }

    zeus_interp_reset_steps(ctx);
    ZeusVal rv = zeus_val_void();
    st = zeus_interp_call(ctx, "__zeus_eval_expr", NULL, 0u, &rv);
    if (st == ZEUS_OK) {
        *out_val = rv.i64;
    }
    return st;
}

void zeus_interp_set_step_limit(ZeusContext *ctx, uint64_t max_steps) {
    if (ctx == NULL) { return; }
    ctx->interp_step_limit = max_steps;
    if (ctx->has_interp) {
        ctx->interp.step_limit = max_steps;
    }
}

uint64_t zeus_interp_get_step_limit(const ZeusContext *ctx) {
    return ctx != NULL ? ctx->interp_step_limit : 0u;
}

uint64_t zeus_interp_get_steps_executed(const ZeusContext *ctx) {
    return (ctx != NULL && ctx->has_interp) ? ctx->interp.steps_executed : 0u;
}

void zeus_interp_reset_steps(ZeusContext *ctx) {
    if (ctx == NULL || !ctx->has_interp) { return; }
    ctx->interp.steps_executed = 0u;
}

void zeus_interp_set_heap_limit(ZeusContext *ctx, size_t max_bytes) {
    if (ctx == NULL) { return; }
    ctx->interp_heap_limit = max_bytes;
    if (ctx->has_interp) {
        ctx->interp.heap_limit = max_bytes;
    }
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
    if (ctx->has_interp) {
        ctx->interp.stack_limit = max_bytes;
        if (ctx->interp.frame_top == 0u && ctx->interp.stack_raw != NULL &&
            ctx->interp.stack_cap != max_bytes) {
            free(ctx->interp.stack_raw);
            ctx->interp.stack_raw = NULL;
            ctx->interp.stack_mem = NULL;
            ctx->interp.stack_cap = 0u;
            ctx->interp.stack_top = 0u;
        }
    }
}

size_t zeus_interp_get_stack_limit(const ZeusContext *ctx) {
    return ctx != NULL ? ctx->interp_stack_limit : 0u;
}

void zeus_interp_set_reg_limit(ZeusContext *ctx, uint32_t max_regs) {
    if (ctx == NULL) { return; }
    ctx->interp_reg_limit = max_regs;
    if (ctx->has_interp) {
        ctx->interp.reg_limit = max_regs;
        if (ctx->interp.frame_top == 0u && ctx->interp.reg_mem != NULL &&
            ctx->interp.reg_cap != (size_t)max_regs) {
            free(ctx->interp.reg_mem);
            ctx->interp.reg_mem = NULL;
            ctx->interp.reg_cap = 0u;
            ctx->interp.reg_top = 0u;
        }
    }
}

uint32_t zeus_interp_get_reg_limit(const ZeusContext *ctx) {
    return ctx != NULL ? ctx->interp_reg_limit : 0u;
}

void zeus_interp_set_call_depth_limit(ZeusContext *ctx, uint32_t max_depth) {
    if (ctx == NULL) { return; }
    ctx->interp_call_depth_limit = max_depth;
    if (ctx->has_interp) {
        ctx->interp.call_depth_limit = max_depth;
        if (ctx->interp.frame_top == 0u && ctx->interp.frame_mem != NULL &&
            ctx->interp.frame_cap != max_depth) {
            free(ctx->interp.frame_mem);
            ctx->interp.frame_mem = NULL;
            ctx->interp.frame_cap = 0u;
        }
    }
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
    if (ctx->has_interp) {
        ctx->interp.host_fns = ctx->interp_host_head;
    }
    return ZEUS_OK;
}

ZeusStatus zeus_interp_add_host_fns(ZeusContext *ctx,
                                  const ZeusInterpHostFnDesc *table, size_t count) {
    if (ctx == NULL || (count > 0u && table == NULL)) {
        return ZEUS_ERR_INVALID_ARG;
    }
    for (size_t i = 0u; i < count; i++) {
        ZeusStatus st = zeus_interp_add_host_fn(ctx, table[i].name,
                                                table[i].fn, table[i].userdata);
        if (st != ZEUS_OK) { return st; }
    }
    return ZEUS_OK;
}

ZeusStatus zeus_interp_allow_host_region(ZeusContext *ctx, const void *base, size_t len, bool writable) {
    if (ctx == NULL || base == NULL || len == 0u) {
        return ZEUS_ERR_INVALID_ARG;
    }
    uintptr_t ubase = (uintptr_t)base;
    if (len > (size_t)(UINTPTR_MAX - ubase)) {
        return ZEUS_ERR_INVALID_ARG;
    }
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
    if (ctx == NULL || base == NULL || ctx->interp_host_region_count == 0u) {
        return false;
    }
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
    if (ctx == NULL) { return NULL; }
    if (!ctx->has_interp) {
        if (zeus_interp_finalize(ctx) != ZEUS_OK) { return NULL; }
    }
    ZeusStatus st = ZEUS_OK;
    ZeusVmProgram *prog = zeus_vm_program_from_module(&ctx->interp, &st);
    return (st == ZEUS_OK) ? prog : NULL;
}

ZeusInterpCoro *zeus_interp_coro_new(ZeusContext *ctx, const char *fn_name,
                                   const ZeusVal *args, size_t arg_count) {
    if (ctx == NULL || fn_name == NULL || !ctx->has_interp) {
        return NULL;
    }
    ZeusInterpFn fi = zeus_interp_get_fn(ctx, fn_name);
    if (fi < 0) {
        ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
        zeus_diag_emitf(&ctx->diags, ZEUS_DIAG_ERROR, loc,
                       "interpreter: coroutine function '%s' not found", fn_name);
        return NULL;
    }
    return zeus_interp_vm_coro_new(ctx, &ctx->interp, (uint32_t)fi, args, arg_count);
}

ZeusInterpCoro *zeus_interp_coro_new_fn(ZeusContext *ctx, ZeusInterpFn fn,
                                      const ZeusVal *args, size_t arg_count) {
    if (ctx == NULL || !ctx->has_interp || fn < 0) {
        return NULL;
    }
    return zeus_interp_vm_coro_new(ctx, &ctx->interp, (uint32_t)fn, args, arg_count);
}

void zeus_interp_coro_free(ZeusInterpCoro *coro) {
    zeus_interp_vm_coro_free(coro);
}

ZeusInterpCoroState zeus_interp_coro_state(const ZeusInterpCoro *coro) {
    return zeus_interp_vm_coro_state(coro);
}

ZeusStatus zeus_interp_coro_resume(ZeusInterpCoro *coro, const ZeusVal *resume_val,
                                 ZeusVal *out_val) {
    return zeus_interp_vm_coro_resume(coro, resume_val, out_val);
}

ZeusStatus zeus_interp_yield(ZeusContext *ctx, const ZeusVal *yield_val) {
    if (ctx == NULL || !ctx->has_interp) {
        return ZEUS_ERR_INVALID_ARG;
    }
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

ZeusStatus zeus_interp_hot_reload_string(ZeusContext *ctx, const char *filename,
                                       const char *src, size_t len) {
    if (ctx == NULL || src == NULL) {
        return ZEUS_ERR_INVALID_ARG;
    }
    if (!ctx->has_interp) {
        ZeusSourceLoc loc = {filename, 0u, 0u, 0u, 0u};
        zeus_diag_emit(&ctx->diags, ZEUS_DIAG_ERROR, loc,
                      "hot-reload: interpreter is not finalized");
        return ZEUS_ERR_INVALID_ARG;
    }
    if (ctx->interp.frame_top > 0u || ctx->interp.active_coro != NULL ||
        zeus_interp_vm_has_active_coro(&ctx->interp)) {
        ZeusSourceLoc loc = {filename, 0u, 0u, 0u, 0u};
        zeus_diag_emit(&ctx->diags, ZEUS_DIAG_ERROR, loc,
                      "hot-reload: cannot reload while execution or coroutines are active");
        return ZEUS_ERR_INVALID_ARG;
    }

    ZeusStagedUnit unit;
    unit.filename = filename != NULL ? filename : "<hot-reload>";
    unit.src = src;
    unit.len = len;
    unit.next = NULL;

    /* 1. Compile & validate the new module FIRST (atomic: old VM untouched on any failure) */
    ZeusIrModule ir_mod;
    ZeusStatus st = build_ir_from_units(ctx, &unit, &ir_mod);
    if (st != ZEUS_OK) {
        zeus_arena_free(&ctx->func_arena);
        zeus_arena_init(&ctx->func_arena, 4u * 1024u);
        return st;
    }

    /* 2. Lower into a fresh temporary ZeusInterpModule */
    ZeusInterpModule new_im;
    zeus_interp_init(&new_im);
    new_im.sandbox_flags = ctx->sandbox_flags;
    new_im.safec_enabled = (ctx->safec_flags & ZEUS_SAFEC_ENABLE) != 0u;
    new_im.ubsan_enabled = (ctx->ubsan_flags != 0u);
    new_im.heap_limit = ctx->interp_heap_limit;
    new_im.stack_limit = ctx->interp_stack_limit;
    new_im.reg_limit = ctx->interp_reg_limit;
    new_im.call_depth_limit = ctx->interp_call_depth_limit;
    new_im.host_regions = ctx->interp_host_regions;
    new_im.host_region_count = ctx->interp_host_region_count;
    new_im.interrupt_flag = ctx->interp.interrupt_flag;
    new_im.stdout_capture = ctx->interp.stdout_capture;
    new_im.debug_active = ctx->interp.debug_active;
    new_im.debug_hook = ctx->interp.debug_hook;
    new_im.debug_ud = ctx->interp.debug_ud;

    bool lok = zeus_interp_lower_module(&new_im, &ir_mod, interp_host_sym_cb, ctx, &ctx->diags);
    zeus_ir_module_free(&ir_mod);
    zeus_arena_free(&ctx->func_arena);
    zeus_arena_init(&ctx->func_arena, 4u * 1024u);
    if (!lok) {
        zeus_interp_free(&new_im);
        return ZEUS_ERR_COMPILE;
    }

    new_im.owner_ctx = ctx;
    new_im.host_fns = ctx->interp_host_head;
    new_im.host_regions = ctx->interp_host_regions;
    new_im.host_region_count = ctx->interp_host_region_count;
    new_im.step_limit = ctx->interp_step_limit;
    new_im.heap_limit = ctx->interp_heap_limit;
    new_im.stack_limit = ctx->interp_stack_limit;
    new_im.reg_limit = ctx->interp_reg_limit;
    new_im.call_depth_limit = ctx->interp_call_depth_limit;
    new_im.sandbox_flags = ctx->sandbox_flags;
    new_im.safec_enabled = (ctx->safec_flags & ZEUS_SAFEC_ENABLE) != 0u;
    new_im.ubsan_enabled = (ctx->ubsan_flags != 0u);
    new_im.steps_executed = ctx->interp.steps_executed;

    /* Remap registered atexit handlers by function name into new_im */
    if (ctx->interp.atexit_count > 0u) {
        new_im.atexit_fns = (uint32_t *)malloc(ctx->interp.atexit_count * sizeof(uint32_t));
        if (new_im.atexit_fns != NULL) {
            new_im.atexit_cap = ctx->interp.atexit_count;
            for (uint32_t ai = 0u; ai < ctx->interp.atexit_count; ai++) {
                uint32_t ofi = ctx->interp.atexit_fns[ai];
                if (ofi < ctx->interp.func_count && ctx->interp.funcs[ofi].name != NULL) {
                    int32_t nfi = zeus_interp_find_func(&new_im, ctx->interp.funcs[ofi].name);
                    if (nfi >= 0) {
                        new_im.atexit_fns[new_im.atexit_count++] = (uint32_t)nfi;
                    }
                }
            }
        }
    }

    /* 3. Type-aware migration of matching global variables (preserving live heap pointers) */
    zeus_interp_migrate_module(&ctx->interp, &new_im, &ctx->diags);

    /* 4. Transfer live guest heap & reusable VM execution buffers from old_im to new_im */
    ZeusInterpModule old_im = ctx->interp;
    new_im.guest_allocs = old_im.guest_allocs;
    new_im.guest_alloc_count = old_im.guest_alloc_count;
    new_im.guest_alloc_cap = old_im.guest_alloc_cap;
    new_im.guest_heap_used = old_im.guest_heap_used;
    old_im.guest_allocs = NULL;
    old_im.guest_alloc_count = 0u;
    old_im.guest_alloc_cap = 0u;
    old_im.guest_heap_used = 0u;

    /* Reuse already-allocated stack/reg/va/frame buffers cleanly with zeroed tops */
    new_im.stack_raw = old_im.stack_raw;
    new_im.stack_mem = old_im.stack_mem;
    new_im.stack_cap = old_im.stack_cap;
    new_im.stack_top = 0u;
    new_im.reg_mem = old_im.reg_mem;
    new_im.reg_cap = old_im.reg_cap;
    new_im.reg_top = 0u;
    new_im.va_mem = old_im.va_mem;
    new_im.va_cap = old_im.va_cap;
    new_im.va_top = 0u;
    new_im.frame_mem = old_im.frame_mem;
    new_im.frame_cap = old_im.frame_cap;
    new_im.frame_top = 0u;
    old_im.stack_raw = NULL;
    old_im.stack_mem = NULL;
    old_im.reg_mem = NULL;
    old_im.va_mem = NULL;
    old_im.frame_mem = NULL;

    /* 5. Atomic swap & cleanup of old bytecode/data/rodata */
    ctx->interp = new_im;
    zeus_interp_free(&old_im);
    return ZEUS_OK;
}

ZeusStatus zeus_interp_hot_reload_file(ZeusContext *ctx, const char *path) {
    if (ctx == NULL || path == NULL || path[0] == '\0') {
        return ZEUS_ERR_INVALID_ARG;
    }
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        ZeusSourceLoc loc = {path, 0u, 0u, 0u, 0u};
        zeus_diag_emitf(&ctx->diags, ZEUS_DIAG_ERROR, loc,
                       "hot-reload: cannot read file '%s'", path);
        return ZEUS_ERR_IO;
    }
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return ZEUS_ERR_IO; }
    long fsz = ftell(fp);
    if (fsz < 0 || fseek(fp, 0, SEEK_SET) != 0) { fclose(fp); return ZEUS_ERR_IO; }
    size_t len = (size_t)fsz;
    char *src = (char *)malloc(len + 1u);
    if (src == NULL) { fclose(fp); return ZEUS_ERR_OUT_OF_MEMORY; }
    if (len > 0u && fread(src, 1u, len, fp) != len) {
        free(src);
        fclose(fp);
        return ZEUS_ERR_IO;
    }
    src[len] = '\0';
    fclose(fp);
    ZeusStatus st = zeus_interp_hot_reload_string(ctx, path, src, len);
    free(src);
    return st;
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
    if (fp == NULL) {
        free(buf);
        ZeusSourceLoc loc = {path, 0u, 0u, 0u, 0u};
        zeus_diag_emitf(&ctx->diags, ZEUS_DIAG_ERROR, loc,
                       "cannot open '%s' for writing bytecode", path);
        return ZEUS_ERR_IO;
    }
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

    ZeusStatus st = zeus_zbc_load(&ctx->interp, buf, len, interp_host_sym_cb, ctx, &ctx->diags);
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
    if (fp == NULL) {
        ZeusSourceLoc loc = {path, 0u, 0u, 0u, 0u};
        zeus_diag_emitf(&ctx->diags, ZEUS_DIAG_ERROR, loc,
                       "cannot open bytecode file '%s'", path);
        return ZEUS_ERR_IO;
    }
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
