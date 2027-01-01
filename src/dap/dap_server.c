#include "dap/dap_server.h"

#include "api/zeus_internal.h"
#include "core/arena.h"
#include "core/buf.h"
#include "core/zeus_core.h"
#include "dap/dbg_dwarf.h"
#include "dap/dbg_target.h"
#include "dap/debug_native.h"
#include "frontend/ast.h"
#include "interp/interp.h"
#include "lsp/lsp_json.h"
#include "zeus.h"
#include "repl/repl_internal.h"

#include <ctype.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * DAP State & Types
 * ========================================================================= */

typedef enum DapStepMode {
    DAP_STEP_RUN = 0,
    DAP_STEP_ENTRY,
    DAP_STEP_IN,
    DAP_STEP_OVER,
    DAP_STEP_OUT
} DapStepMode;

typedef struct DapBreakpoint {
    char *file;
    uint32_t line;
} DapBreakpoint;

typedef enum DapVarRefKind {
    DAP_VREF_LOCALS = 0,
    DAP_VREF_GLOBALS,
    DAP_VREF_STRUCT,
    DAP_VREF_ARRAY
} DapVarRefKind;

typedef struct DapVarRef {
    DapVarRefKind kind;
    uint32_t frame_idx; /* Index in live frames[] (0..frame_count-1) for LOCALS */
    const ZeusType *type;
    const uint8_t *addr;
    size_t size;
} DapVarRef;

typedef struct DapNatBp {
    char *file;
    uint32_t line;
    uint64_t addr;
    char *cond;
} DapNatBp;

typedef enum DapNatVarRefKind {
    DAP_NVREF_LOCALS = 0,
    DAP_NVREF_REGISTERS,
    DAP_NVREF_STRUCT,
    DAP_NVREF_ARRAY
} DapNatVarRefKind;

typedef struct DapNatVarRef {
    DapNatVarRefKind kind;
    uint64_t tid;
    uint32_t frame_idx;
    const DbgType *type;
    uint64_t addr;
} DapNatVarRef;

typedef struct DapNatThreadSnap {
    uint64_t tid;
    DbgRegs regs;
    NatFrame frames[64];
    size_t frame_count;
    uint32_t base_frame_id; /* 1-based globally unique frameId base across threads */
} DapNatThreadSnap;

typedef struct DapServer {
    int64_t next_seq;
    bool initialized;
    bool launched;
    bool configured;
    bool disconnected;
    bool terminated;

    /* Native OS debugger mode */
    bool native_mode;
    bool is_attach;
    char *remote_addr;
    NatSession nat;
    DapNatBp *nat_bps;
    size_t nat_bp_count;
    size_t nat_bp_cap;
    DapNatVarRef *nat_vrefs;
    uint32_t nat_vref_count;
    uint32_t nat_vref_cap;
    DapNatThreadSnap *nat_snaps;
    size_t nat_snap_count;
    size_t nat_snap_cap;
    uint32_t nat_next_frame_id;
    uint64_t nat_stopped_tid;

    /* Launch configuration */
    char *program;
    char **prog_args;
    size_t prog_arg_count;
    bool stop_on_entry;
    bool safec_on;
    bool ubsan_on;
    bool c23_on;
    uint64_t step_limit;

    /* Live interpreter context */
    ZeusContext *ctx;
    ZeusBuf stdout_cap;

    /* Breakpoints */
    DapBreakpoint *bps;
    size_t bp_count;
    size_t bp_cap;

    /* Stepping state */
    DapStepMode step_mode;
    uint32_t step_target_depth;

    /* Active paused-frame inspection state (valid only while inside dap_debug_hook) */
    const ZeusInterpDebugFrame *cur_frames;
    uint32_t cur_frame_count;
    DapVarRef *var_refs;
    uint32_t var_ref_count;
    uint32_t var_ref_cap;
} DapServer;

static char *dap_strdup(const char *s) {
    if (s == NULL) { return NULL; }
    size_t n = strlen(s);
    char *p = (char *)malloc(n + 1u);
    if (p != NULL) { memcpy(p, s, n + 1u); }
    return p;
}

static const char *dap_basename(const char *path) {
    if (path == NULL) { return ""; }
    const char *s = strrchr(path, '/');
    const char *b = strrchr(path, '\\');
    const char *sep = s;
    if (b != NULL && (sep == NULL || b > sep)) { sep = b; }
    return sep != NULL ? (sep + 1) : path;
}

static bool dap_paths_match(const char *a, const char *b) {
    if (a == NULL || b == NULL) { return false; }
    if (strcmp(a, b) == 0) { return true; }
    return strcmp(dap_basename(a), dap_basename(b)) == 0;
}

static bool dap_file_exists(const char *path) {
    if (path == NULL || path[0] == '\0') { return false; }
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) { return false; }
    fclose(fp);
    return true;
}

static void dap_add_default_sys_includes(ZeusContext *ctx) {
#if defined(ZEUS_BUILTIN_INCLUDE_DIR)
    (void)zeus_add_system_include_path(ctx, ZEUS_BUILTIN_INCLUDE_DIR);
#endif
    ZeusTargetKind tk = zeus_get_target(ctx);
    if (tk == ZEUS_TARGET_ARM64_DARWIN || tk == ZEUS_TARGET_X86_64_DARWIN) {
        const char *env_sdk = getenv("SDKROOT");
        if (env_sdk != NULL && env_sdk[0] != '\0') {
            char buf[1024];
            int n = snprintf(buf, sizeof(buf), "%s/usr/include", env_sdk);
            if (n > 0 && (size_t)n < sizeof(buf)) {
                (void)zeus_add_system_include_path(ctx, buf);
                return;
            }
        }
        static const char *const k_sdk[] = {
            "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/include",
            "/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk/usr/include"
        };
        for (size_t i = 0u; i < ZEUS_ARRAY_LEN(k_sdk); i++) {
            char probe[1024];
            (void)snprintf(probe, sizeof(probe), "%s/stdio.h", k_sdk[i]);
            if (dap_file_exists(probe)) {
                (void)zeus_add_system_include_path(ctx, k_sdk[i]);
                break;
            }
        }
    } else if (tk == ZEUS_TARGET_ARM64_LINUX || tk == ZEUS_TARGET_X86_64_LINUX) {
        if (tk == ZEUS_TARGET_ARM64_LINUX) {
            (void)zeus_add_system_include_path(ctx, "/usr/include/aarch64-linux-gnu");
        } else {
            (void)zeus_add_system_include_path(ctx, "/usr/include/x86_64-linux-gnu");
        }
        (void)zeus_add_system_include_path(ctx, "/usr/local/include");
        (void)zeus_add_system_include_path(ctx, "/usr/include");
    } else if (tk == ZEUS_TARGET_ARM64_WINDOWS || tk == ZEUS_TARGET_X86_64_WINDOWS) {
        (void)zeus_add_system_include_path(ctx, "C:/llvm-mingw/include");
        (void)zeus_add_system_include_path(
            ctx, tk == ZEUS_TARGET_ARM64_WINDOWS ? "C:/llvm-mingw/aarch64-w64-mingw32/include"
                                                : "C:/llvm-mingw/x86_64-w64-mingw32/include");
    }
}

/* =========================================================================
 * DAP Wire Protocol Helpers
 * ========================================================================= */

static void dap_send_response(DapServer *d, int64_t req_seq, const char *cmd,
                              bool success, const char *err_msg,
                              const char *body_json, size_t body_len) {
    ZeusBuf b;
    zeus_buf_init(&b);
    char hdr[128];
    (void)snprintf(hdr, sizeof(hdr),
                   "{\"seq\":%lld,\"type\":\"response\",\"request_seq\":%lld,\"success\":%s,\"command\":",
                   (long long)(++d->next_seq), (long long)req_seq, success ? "true" : "false");
    (void)zeus_buf_push_str(&b, hdr);
    (void)zeus_json_buf_str(&b, cmd);
    if (!success && err_msg != NULL) {
        (void)zeus_buf_push_str(&b, ",\"message\":");
        (void)zeus_json_buf_str(&b, err_msg);
    }
    if (body_json != NULL && body_len > 0u) {
        (void)zeus_buf_push_str(&b, ",\"body\":");
        (void)zeus_buf_push_bytes(&b, body_json, body_len);
    }
    (void)zeus_buf_push_u8(&b, '}');
    (void)zeus_jsonrpc_write_message(stdout, (const char *)b.data, b.len);
    zeus_buf_free(&b);
}

static void dap_send_event(DapServer *d, const char *event_name,
                           const char *body_json, size_t body_len) {
    ZeusBuf b;
    zeus_buf_init(&b);
    char hdr[128];
    (void)snprintf(hdr, sizeof(hdr), "{\"seq\":%lld,\"type\":\"event\",\"event\":",
                   (long long)(++d->next_seq));
    (void)zeus_buf_push_str(&b, hdr);
    (void)zeus_json_buf_str(&b, event_name);
    if (body_json != NULL && body_len > 0u) {
        (void)zeus_buf_push_str(&b, ",\"body\":");
        (void)zeus_buf_push_bytes(&b, body_json, body_len);
    }
    (void)zeus_buf_push_u8(&b, '}');
    (void)zeus_jsonrpc_write_message(stdout, (const char *)b.data, b.len);
    zeus_buf_free(&b);
}

static void dap_flush_stdout(DapServer *d) {
    if (d->stdout_cap.len == 0u) { return; }
    ZeusBuf b;
    zeus_buf_init(&b);
    (void)zeus_buf_push_str(&b, "{\"category\":\"stdout\",\"output\":");
    (void)zeus_json_buf_strn(&b, (const char *)d->stdout_cap.data, d->stdout_cap.len);
    (void)zeus_buf_push_u8(&b, '}');
    dap_send_event(d, "output", (const char *)b.data, b.len);
    zeus_buf_free(&b);
    zeus_buf_clear(&d->stdout_cap);
}

/* =========================================================================
 * Variable Reference Table & Value Inspection
 * ========================================================================= */

static void dap_clear_var_refs(DapServer *d) {
    d->var_ref_count = 0u;
}

#define DAP_MAX_VAR_REFS 4096u
#define DAP_MAX_BREAKPOINTS 4096u

static uint32_t dap_alloc_var_ref(DapServer *d, DapVarRefKind kind, uint32_t frame_idx,
                                  const ZeusType *ty, const uint8_t *addr, size_t sz) {
    if (d->var_ref_count >= DAP_MAX_VAR_REFS) { return 0u; }
    if (d->var_ref_count >= d->var_ref_cap) {
        uint32_t nc = d->var_ref_cap != 0u ? (d->var_ref_cap * 2u) : 32u;
        if (nc > DAP_MAX_VAR_REFS) { nc = DAP_MAX_VAR_REFS; }
        DapVarRef *nr = (DapVarRef *)zeus_realloc_array(d->var_refs, (size_t)nc, sizeof(DapVarRef));
        if (nr == NULL) { return 0u; }
        d->var_refs = nr;
        d->var_ref_cap = nc;
    }
    DapVarRef *vr = &d->var_refs[d->var_ref_count++];
    vr->kind = kind;
    vr->frame_idx = frame_idx;
    vr->type = ty;
    vr->addr = addr;
    vr->size = sz;
    return d->var_ref_count; /* 1-based handle */
}

static uint32_t dap_child_ref_for_val(DapServer *d, const ZeusType *ty,
                                      const uint8_t *addr, size_t sz) {
    if (ty == NULL || addr == NULL || sz == 0u) { return 0u; }
    if ((ty->kind == TY_STRUCT || ty->kind == TY_UNION) && ty->fields != NULL) {
        return dap_alloc_var_ref(d, DAP_VREF_STRUCT, 0u, ty, addr, sz);
    }
    if ((ty->kind == TY_ARRAY || ty->kind == TY_VECTOR) && ty->base != NULL && ty->base->size > 0u) {
        return dap_alloc_var_ref(d, DAP_VREF_ARRAY, 0u, ty, addr, sz);
    }
    if (ty->kind == TY_PTR && ty->base != NULL &&
        (ty->base->kind == TY_STRUCT || ty->base->kind == TY_UNION) &&
        ty->base->fields != NULL && sz >= sizeof(void *)) {
        void *p = NULL;
        memcpy(&p, addr, sizeof(p));
        if (p != NULL && zeus_interp_ptr_valid(d->ctx, p, (size_t)ty->base->size, false)) {
            return dap_alloc_var_ref(d, DAP_VREF_STRUCT, 0u, ty->base,
                                     (const uint8_t *)p, (size_t)ty->base->size);
        }
    }
    return 0u;
}

static void dap_emit_var_item(DapServer *d, ZeusBuf *out, bool *first,
                              const char *name, const ZeusType *ty,
                              const uint8_t *addr, size_t sz) {
    if (!*first) { (void)zeus_buf_push_u8(out, ','); }
    *first = false;

    ZeusBuf val_s, type_s;
    zeus_buf_init(&val_s);
    zeus_buf_init(&type_s);
    if (ty != NULL) {
        zeus_repl_format_type_name(&type_s, ty);
        if (addr != NULL && sz > 0u) {
            zeus_repl_pretty_value(NULL, d->ctx, ty, addr, sz, false, true, &val_s);
        } else {
            (void)zeus_buf_push_str(&val_s, "<unavailable>");
        }
    } else {
        (void)zeus_buf_push_str(&type_s, "<unknown>");
        (void)zeus_buf_push_str(&val_s, "<unavailable>");
    }
    uint32_t child_ref = dap_child_ref_for_val(d, ty, addr, sz);

    (void)zeus_buf_push_str(out, "{\"name\":");
    (void)zeus_json_buf_str(out, name != NULL ? name : "");
    (void)zeus_buf_push_str(out, ",\"value\":");
    (void)zeus_json_buf_strn(out, val_s.data != NULL ? (const char *)val_s.data : "", val_s.len);
    (void)zeus_buf_push_str(out, ",\"type\":");
    (void)zeus_json_buf_strn(out, type_s.data != NULL ? (const char *)type_s.data : "", type_s.len);
    char rbuf[64];
    (void)snprintf(rbuf, sizeof(rbuf), ",\"variablesReference\":%u}", child_ref);
    (void)zeus_buf_push_str(out, rbuf);

    zeus_buf_free(&val_s);
    zeus_buf_free(&type_s);
}

static bool dap_get_local_addr(const ZeusInterpModule *im, const ZeusInterpDebugFrame *fr,
                               const ZeusInterpDbgVar *dv, const uint8_t **out_addr, size_t *out_sz) {
    if (dv == NULL || dv->c_type == NULL) { return false; }
    size_t sz = (size_t)(dv->c_type->size > 0u ? dv->c_type->size : 1u);
    if (dv->frame_off != UINT32_MAX && fr->frame_sp != NULL) {
        const ZeusInterpFunc *fn = &im->funcs[fr->func_idx];
        if ((size_t)dv->frame_off + sz <= (size_t)fn->frame_size) {
            *out_addr = fr->frame_sp + dv->frame_off;
            *out_sz = sz;
            return true;
        }
    }
    if (dv->reg_idx != UINT32_MAX && fr->regs != NULL) {
        const ZeusInterpFunc *fn = &im->funcs[fr->func_idx];
        if (dv->reg_idx < fn->reg_count && sz <= sizeof(ZeusVmReg)) {
            *out_addr = (const uint8_t *)&fr->regs[dv->reg_idx];
            *out_sz = sz;
            return true;
        }
    }
    return false;
}

/* =========================================================================
 * Watch / Evaluate Expression Engine (Fast Path + General C11 Eval)
 * ========================================================================= */

static bool dap_eval_path_fast(DapServer *d, const ZeusInterpDebugFrame *fr,
                               const char *expr, const ZeusType **out_ty,
                               const uint8_t **out_addr, size_t *out_sz) {
    const char *p = expr;
    while (*p != '\0' && isspace((unsigned char)*p)) { p++; }
    if (!isalpha((unsigned char)*p) && *p != '_') { return false; }
    const char *s = p;
    while (isalnum((unsigned char)*p) || *p == '_') { p++; }
    size_t idlen = (size_t)(p - s);
    if (idlen == 0u || idlen >= 128u) { return false; }
    char id[128];
    memcpy(id, s, idlen);
    id[idlen] = '\0';

    const ZeusType *cur_ty = NULL;
    const uint8_t *cur_addr = NULL;
    size_t cur_sz = 0u;
    const ZeusInterpModule *im = &d->ctx->interp;

    /* Search locals/params in selected frame first */
    if (fr != NULL && fr->func_idx < im->func_count) {
        const ZeusInterpFunc *fn = &im->funcs[fr->func_idx];
        for (uint32_t i = 0u; i < fn->dbg_var_count; i++) {
            if (fn->dbg_vars[i].name != NULL && strcmp(fn->dbg_vars[i].name, id) == 0) {
                if (dap_get_local_addr(im, fr, &fn->dbg_vars[i], &cur_addr, &cur_sz)) {
                    cur_ty = fn->dbg_vars[i].c_type;
                    break;
                }
            }
        }
    }
    /* Fallback to globals */
    if (cur_ty == NULL) {
        for (uint32_t i = 0u; i < im->global_count; i++) {
            if (im->globals[i].name != NULL && strcmp(im->globals[i].name, id) == 0) {
                cur_ty = im->globals[i].c_type;
                cur_addr = (const uint8_t *)im->globals[i].addr;
                cur_sz = im->globals[i].size;
                break;
            }
        }
    }
    if (cur_ty == NULL || cur_addr == NULL) { return false; }

    /* Follow optional .field / ->field / [index] suffix chain */
    for (;;) {
        while (*p != '\0' && isspace((unsigned char)*p)) { p++; }
        if (*p == '\0') {
            *out_ty = cur_ty;
            *out_addr = cur_addr;
            *out_sz = cur_sz;
            return true;
        }
        if (*p == '.' || (*p == '-' && p[1] == '>')) {
            bool is_arrow = (*p == '-');
            p += is_arrow ? 2 : 1;
            while (*p != '\0' && isspace((unsigned char)*p)) { p++; }
            if (is_arrow) {
                if (cur_ty->kind != TY_PTR || cur_ty->base == NULL || cur_sz < sizeof(void *)) {
                    return false;
                }
                void *ptr_v = NULL;
                memcpy(&ptr_v, cur_addr, sizeof(ptr_v));
                if (ptr_v == NULL ||
                    !zeus_interp_ptr_valid(d->ctx, ptr_v, (size_t)cur_ty->base->size, false)) {
                    return false;
                }
                cur_ty = cur_ty->base;
                cur_addr = (const uint8_t *)ptr_v;
                cur_sz = (size_t)cur_ty->size;
            }
            if (cur_ty->kind != TY_STRUCT && cur_ty->kind != TY_UNION) { return false; }
            const char *fs = p;
            while (isalnum((unsigned char)*p) || *p == '_') { p++; }
            size_t flen = (size_t)(p - fs);
            if (flen == 0u || flen >= 128u) { return false; }
            char fname[128];
            memcpy(fname, fs, flen);
            fname[flen] = '\0';
            const ZeusField *found = NULL;
            for (const ZeusField *f = cur_ty->fields; f != NULL; f = f->next) {
                if (f->name.ptr != NULL && strcmp(f->name.ptr, fname) == 0) {
                    found = f;
                    break;
                }
            }
            if (found == NULL || found->type == NULL ||
                found->offset + found->type->size > cur_sz) {
                return false;
            }
            cur_addr += found->offset;
            cur_ty = found->type;
            cur_sz = (size_t)cur_ty->size;
        } else if (*p == '[') {
            p++;
            while (*p != '\0' && isspace((unsigned char)*p)) { p++; }
            char *endp = NULL;
            long long idx = strtoll(p, &endp, 0);
            if (endp == p || idx < 0) { return false; }
            p = endp;
            while (*p != '\0' && isspace((unsigned char)*p)) { p++; }
            if (*p != ']') { return false; }
            p++;
            if ((cur_ty->kind == TY_ARRAY || cur_ty->kind == TY_VECTOR) && cur_ty->base != NULL && cur_ty->base->size > 0u) {
                size_t esz = (size_t)cur_ty->base->size;
                if ((uint64_t)idx >= (uint64_t)(cur_sz / esz)) { return false; }
                cur_addr += (size_t)idx * esz;
                cur_ty = cur_ty->base;
                cur_sz = esz;
            } else if (cur_ty->kind == TY_PTR && cur_ty->base != NULL &&
                       cur_ty->base->size > 0u && cur_sz >= sizeof(void *)) {
                void *ptr_v = NULL;
                memcpy(&ptr_v, cur_addr, sizeof(ptr_v));
                size_t esz = (size_t)cur_ty->base->size;
                if (ptr_v == NULL) { return false; }
                uintptr_t pbase = (uintptr_t)ptr_v;
                if ((uint64_t)idx > (uint64_t)((UINTPTR_MAX - pbase) / esz)) { return false; }
                const uint8_t *elem = (const uint8_t *)(pbase + (size_t)idx * esz);
                if (!zeus_interp_ptr_valid(d->ctx, elem, esz, false)) {
                    return false;
                }
                cur_addr = elem;
                cur_ty = cur_ty->base;
                cur_sz = esz;
            } else {
                return false;
            }
        } else {
            return false;
        }
    }
}

static bool dap_type_contains_record(const ZeusType *ty, uint32_t depth) {
    if (ty == NULL || depth > 16u) { return true; }
    if (ty->kind == TY_STRUCT || ty->kind == TY_UNION || ty->kind == TY_ENUM) { return true; }
    if (ty->kind == TY_PTR || ty->kind == TY_ARRAY || ty->kind == TY_VECTOR) {
        return dap_type_contains_record(ty->base, depth + 1u);
    }
    return false;
}

static bool dap_expr_is_safe_c(const char *expr) {
    if (expr == NULL || expr[0] == '\0') { return false; }
    int paren = 0;
    bool in_str = false;
    bool in_chr = false;
    for (const char *p = expr; *p != '\0'; p++) {
        char c = *p;
        if (in_str) {
            if (c == '\\' && p[1] != '\0') { p++; continue; }
            if (c == '"') { in_str = false; }
            continue;
        }
        if (in_chr) {
            if (c == '\\' && p[1] != '\0') { p++; continue; }
            if (c == '\'') { in_chr = false; }
            continue;
        }
        if (c == '"') { in_str = true; continue; }
        if (c == '\'') { in_chr = true; continue; }
        /* Reject preprocessor directives, statements, and block escapes */
        if (c == '#' || c == ';' || c == '{' || c == '}') { return false; }
        if (c == '(') { paren++; }
        else if (c == ')') {
            if (paren == 0) { return false; }
            paren--;
        }
    }
    return !in_str && !in_chr && paren == 0;
}

static bool dap_eval_general_c(DapServer *d, const ZeusInterpDebugFrame *fr,
                               const char *expr, ZeusBuf *out_val, ZeusBuf *out_type) {
    if (!dap_expr_is_safe_c(expr)) { return false; }

    /* Build a sandboxed self-contained C11 snippet binding live scalars/globals by extern symbol! */
    ZeusContext *ectx = zeus_new();
    if (ectx == NULL) { return false; }
    zeus_set_sandbox(ectx, ZEUS_SANDBOX_NO_IO | ZEUS_SANDBOX_NO_FS_INCLUDES);
    if (d->c23_on) { zeus_set_std(ectx, ZEUS_STD_C23); }
    zeus_set_opt_level(ectx, ZEUS_OPT_O0);
    zeus_interp_set_step_limit(ectx, 100000u);

    ZeusBuf src, eval_stdout;
    zeus_buf_init(&src);
    zeus_buf_init(&eval_stdout);
    (void)zeus_buf_push_str(&src, "#include <stdint.h>\n#include <stddef.h>\n#include <stdbool.h>\n");

    const ZeusInterpModule *im = &d->ctx->interp;
    /* Emit extern decls for scalar/pointer globals & bind their live host addresses */
    for (uint32_t i = 0u; i < im->global_count; i++) {
        const ZeusInterpGlobalDesc *g = &im->globals[i];
        if (g->name == NULL || g->addr == NULL || g->c_type == NULL) { continue; }
        if (strncmp(g->name, "__zeus_", 7u) == 0 || g->name[0] == '.') { continue; }
        if (dap_type_contains_record(g->c_type, 0u)) { continue; }
        /* Skip if shadowed by a local in fr */
        bool shadowed = false;
        if (fr != NULL && fr->func_idx < im->func_count) {
            const ZeusInterpFunc *fn = &im->funcs[fr->func_idx];
            for (uint32_t j = 0u; j < fn->dbg_var_count; j++) {
                if (fn->dbg_vars[j].name != NULL && strcmp(fn->dbg_vars[j].name, g->name) == 0) {
                    shadowed = true;
                    break;
                }
            }
        }
        if (shadowed) { continue; }
        (void)zeus_buf_push_str(&src, "extern ");
        zeus_repl_format_type_decl(&src, g->c_type, g->name, false, false);
        (void)zeus_buf_push_str(&src, ";\n");
        (void)zeus_add_symbol(ectx, g->name, g->addr);
        (void)zeus_interp_allow_host_region(ectx, g->addr, g->size, false);
    }

    /* Emit extern decls for scalar/pointer/array locals & params of paused frame (deduplicated) */
    if (fr != NULL && fr->func_idx < im->func_count) {
        const ZeusInterpFunc *fn = &im->funcs[fr->func_idx];
        for (uint32_t i = 0u; i < fn->dbg_var_count; i++) {
            const ZeusInterpDbgVar *dv = &fn->dbg_vars[i];
            if (dv->name == NULL || dv->c_type == NULL) { continue; }
            if (dap_type_contains_record(dv->c_type, 0u)) { continue; }
            bool dup = false;
            for (uint32_t k = 0u; k < i; k++) {
                if (fn->dbg_vars[k].name != NULL && strcmp(fn->dbg_vars[k].name, dv->name) == 0) {
                    dup = true;
                    break;
                }
            }
            if (dup) { continue; }
            const uint8_t *addr = NULL;
            size_t sz = 0u;
            if (!dap_get_local_addr(im, fr, dv, &addr, &sz)) { continue; }
            (void)zeus_buf_push_str(&src, "extern ");
            zeus_repl_format_type_decl(&src, dv->c_type, dv->name, false, false);
            (void)zeus_buf_push_str(&src, ";\n");
            (void)zeus_add_symbol(ectx, dv->name, (void *)(uintptr_t)addr);
            (void)zeus_interp_allow_host_region(ectx, addr, sz, false);
        }
    }

    (void)zeus_buf_push_str(&src, "int64_t __zeus_dap_eval(void) { return (int64_t)(");
    (void)zeus_buf_push_str(&src, expr);
    (void)zeus_buf_push_str(&src, "); }\n");

    bool ok = false;
    if (zeus_add_string(ectx, "<dap-eval>", (const char *)src.data, src.len) == ZEUS_OK &&
        zeus_interp_finalize(ectx) == ZEUS_OK) {
        /* Capture any stdout inside eval so DAP Content-Length framing is never corrupted */
        ectx->interp.stdout_capture = &eval_stdout;
        ZeusVal rv = zeus_val_void();
        if (zeus_interp_call(ectx, "__zeus_dap_eval", NULL, 0u, &rv) == ZEUS_OK) {
            char nbuf[64];
            (void)snprintf(nbuf, sizeof(nbuf), "%lld", (long long)rv.i64);
            (void)zeus_buf_push_str(out_val, nbuf);
            (void)zeus_buf_push_str(out_type, "int64_t");
            ok = true;
        }
    }
    zeus_buf_free(&eval_stdout);
    zeus_buf_free(&src);
    zeus_free(ectx);
    return ok;
}

/* =========================================================================
 * Breakpoint Management
 * ========================================================================= */

static uint32_t dap_verify_bp_line(const DapServer *d, const char *file, uint32_t req_line,
                                   bool *out_verified) {
    *out_verified = false;
    if (d->ctx == NULL || !d->ctx->has_interp || file == NULL) {
        return req_line;
    }
    const ZeusInterpModule *im = &d->ctx->interp;
    uint32_t best = 0u;
    for (uint32_t fi = 0u; fi < im->func_count; fi++) {
        const ZeusInterpFunc *fn = &im->funcs[fi];
        if (!fn->is_defined || fn->code_lines == NULL) { continue; }
        if (fn->src_file != NULL && !dap_paths_match(fn->src_file, file)) { continue; }
        for (uint32_t pc = 0u; pc < fn->code_count; pc++) {
            uint32_t ln = fn->code_lines[pc];
            if (ln == 0u) { continue; }
            if (ln == req_line) {
                *out_verified = true;
                return ln;
            }
            if (ln > req_line && (best == 0u || ln < best)) {
                best = ln;
            }
        }
    }
    if (best != 0u) {
        *out_verified = true;
        return best;
    }
    return req_line;
}

static bool dap_hits_breakpoint(const DapServer *d, const char *file, uint32_t line) {
    for (size_t i = 0u; i < d->bp_count; i++) {
        if (d->bps[i].line == line &&
            (d->bps[i].file == NULL || file == NULL || dap_paths_match(d->bps[i].file, file))) {
            return true;
        }
    }
    return false;
}

static void handle_set_breakpoints(DapServer *d, int64_t req_seq, const ZeusJsonVal *args) {
    const ZeusJsonVal *src = zeus_json_obj_get(args, "source");
    const char *path = zeus_json_get_str(src, "path");
    if (path == NULL) { path = zeus_json_get_str(src, "name"); }

    /* Remove existing breakpoints for this file */
    size_t dst = 0u;
    for (size_t i = 0u; i < d->bp_count; i++) {
        if (path != NULL && d->bps[i].file != NULL && dap_paths_match(d->bps[i].file, path)) {
            free(d->bps[i].file);
        } else {
            d->bps[dst++] = d->bps[i];
        }
    }
    d->bp_count = dst;

    ZeusBuf body;
    zeus_buf_init(&body);
    (void)zeus_buf_push_str(&body, "{\"breakpoints\":[");

    const ZeusJsonVal *bps_arr = zeus_json_obj_get(args, "breakpoints");
    if (bps_arr != NULL && bps_arr->kind == ZEUS_JSON_ARRAY) {
        size_t i = 0u;
        for (const ZeusJsonElem *el = bps_arr->arr.head; el != NULL; el = el->next, i++) {
            const ZeusJsonVal *bp = el->val;
            int64_t raw_line = zeus_json_get_i64(bp, "line", 0);
            uint32_t req_line = (raw_line > 0 && raw_line <= (int64_t)UINT32_MAX)
                                    ? (uint32_t)raw_line
                                    : 0u;
            bool verified = false;
            uint32_t resolved = (req_line > 0u) ? dap_verify_bp_line(d, path, req_line, &verified) : 0u;
            if (req_line > 0u && d->bp_count < DAP_MAX_BREAKPOINTS) {
                if (d->bp_count >= d->bp_cap) {
                    size_t nc = d->bp_cap != 0u ? (d->bp_cap * 2u) : 16u;
                    if (nc > DAP_MAX_BREAKPOINTS) { nc = DAP_MAX_BREAKPOINTS; }
                    DapBreakpoint *nb = (DapBreakpoint *)zeus_realloc_array(d->bps, nc, sizeof(DapBreakpoint));
                    if (nb != NULL) { d->bps = nb; d->bp_cap = nc; }
                }
                if (d->bp_count < d->bp_cap) {
                    d->bps[d->bp_count].file = dap_strdup(path != NULL ? path : "");
                    d->bps[d->bp_count].line = resolved;
                    d->bp_count++;
                }
            }
            if (i > 0u) { (void)zeus_buf_push_u8(&body, ','); }
            char bbuf[96];
            (void)snprintf(bbuf, sizeof(bbuf), "{\"verified\":%s,\"line\":%u}",
                           verified ? "true" : "false", resolved);
            (void)zeus_buf_push_str(&body, bbuf);
        }
    }
    (void)zeus_buf_push_str(&body, "]}");
    dap_send_response(d, req_seq, "setBreakpoints", true, NULL, (const char *)body.data, body.len);
    zeus_buf_free(&body);
}

/* =========================================================================
 * Paused-State Inspection Handlers
 * ========================================================================= */

static void handle_stack_trace(DapServer *d, int64_t req_seq) {
    ZeusBuf body;
    zeus_buf_init(&body);
    (void)zeus_buf_push_str(&body, "{\"stackFrames\":[");
    for (uint32_t idx = 0u; idx < d->cur_frame_count; idx++) {
        /* Top of stack is frameId = 1 (cur_frames[cur_frame_count - 1]) */
        uint32_t fi = d->cur_frame_count - 1u - idx;
        const ZeusInterpDebugFrame *fr = &d->cur_frames[fi];
        if (idx > 0u) { (void)zeus_buf_push_u8(&body, ','); }
        const char *fpath = fr->src_file != NULL ? fr->src_file : (d->program != NULL ? d->program : "");
        const char *fname = fr->func_name != NULL ? fr->func_name : "<anonymous>";
        char fhdr[96];
        (void)snprintf(fhdr, sizeof(fhdr), "{\"id\":%u,\"name\":", idx + 1u);
        (void)zeus_buf_push_str(&body, fhdr);
        (void)zeus_json_buf_str(&body, fname);
        (void)zeus_buf_push_str(&body, ",\"source\":{\"name\":");
        (void)zeus_json_buf_str(&body, dap_basename(fpath));
        (void)zeus_buf_push_str(&body, ",\"path\":");
        (void)zeus_json_buf_str(&body, fpath);
        char lbuf[64];
        (void)snprintf(lbuf, sizeof(lbuf), "},\"line\":%u,\"column\":1}", fr->line > 0u ? fr->line : 1u);
        (void)zeus_buf_push_str(&body, lbuf);
    }
    char foot[64];
    (void)snprintf(foot, sizeof(foot), "],\"totalFrames\":%u}", d->cur_frame_count);
    (void)zeus_buf_push_str(&body, foot);
    dap_send_response(d, req_seq, "stackTrace", true, NULL, (const char *)body.data, body.len);
    zeus_buf_free(&body);
}

static void handle_scopes(DapServer *d, int64_t req_seq, const ZeusJsonVal *args) {
    int64_t fid = zeus_json_get_i64(args, "frameId", 1);
    if (d->cur_frame_count == 0u || fid < 1 || fid > (int64_t)UINT32_MAX ||
        (uint32_t)fid > d->cur_frame_count) {
        dap_send_response(d, req_seq, "scopes", false, "invalid frameId", NULL, 0u);
        return;
    }
    uint32_t fi = d->cur_frame_count - (uint32_t)fid;
    uint32_t loc_ref = dap_alloc_var_ref(d, DAP_VREF_LOCALS, fi, NULL, NULL, 0u);
    uint32_t glob_ref = dap_alloc_var_ref(d, DAP_VREF_GLOBALS, 0u, NULL, NULL, 0u);
    char body[256];
    int n = snprintf(body, sizeof(body),
                     "{\"scopes\":["
                     "{\"name\":\"Locals\",\"variablesReference\":%u,\"expensive\":false},"
                     "{\"name\":\"Globals\",\"variablesReference\":%u,\"expensive\":false}"
                     "]}",
                     loc_ref, glob_ref);
    dap_send_response(d, req_seq, "scopes", true, NULL, body, n > 0 ? (size_t)n : 0u);
}

static void handle_variables(DapServer *d, int64_t req_seq, const ZeusJsonVal *args) {
    int64_t raw_vref = zeus_json_get_i64(args, "variablesReference", 0);
    uint32_t vref = (raw_vref >= 0 && raw_vref <= (int64_t)UINT32_MAX) ? (uint32_t)raw_vref : 0u;
    ZeusBuf body;
    zeus_buf_init(&body);
    (void)zeus_buf_push_str(&body, "{\"variables\":[");
    bool first = true;

    if (vref >= 1u && vref <= d->var_ref_count && d->ctx != NULL && d->ctx->has_interp) {
        /* Copy DapVarRef by value because dap_emit_var_item may realloc d->var_refs! */
        DapVarRef vr = d->var_refs[vref - 1u];
        const ZeusInterpModule *im = &d->ctx->interp;

        if (vr.kind == DAP_VREF_LOCALS && vr.frame_idx < d->cur_frame_count) {
            const ZeusInterpDebugFrame *fr = &d->cur_frames[vr.frame_idx];
            if (fr->func_idx < im->func_count) {
                const ZeusInterpFunc *fn = &im->funcs[fr->func_idx];
                for (uint32_t i = 0u; i < fn->dbg_var_count; i++) {
                    const ZeusInterpDbgVar *dv = &fn->dbg_vars[i];
                    const uint8_t *addr = NULL;
                    size_t sz = 0u;
                    if (dap_get_local_addr(im, fr, dv, &addr, &sz)) {
                        dap_emit_var_item(d, &body, &first, dv->name, dv->c_type, addr, sz);
                    }
                }
            }
        } else if (vr.kind == DAP_VREF_GLOBALS) {
            for (uint32_t i = 0u; i < im->global_count; i++) {
                const ZeusInterpGlobalDesc *g = &im->globals[i];
                if (g->name == NULL || g->addr == NULL) { continue; }
                if (strncmp(g->name, "__zeus_", 7u) == 0 || g->name[0] == '.') { continue; }
                dap_emit_var_item(d, &body, &first, g->name, g->c_type,
                                  (const uint8_t *)g->addr, g->size);
            }
        } else if (vr.kind == DAP_VREF_STRUCT && vr.type != NULL && vr.addr != NULL) {
            for (const ZeusField *f = vr.type->fields; f != NULL; f = f->next) {
                if (f->name.ptr == NULL || f->name.len == 0u || f->type == NULL) { continue; }
                if (f->offset + f->type->size > vr.size) { continue; }
                dap_emit_var_item(d, &body, &first, f->name.ptr, f->type,
                                  vr.addr + f->offset, (size_t)f->type->size);
            }
        } else if (vr.kind == DAP_VREF_ARRAY && vr.type != NULL && vr.type->base != NULL &&
                   vr.type->base->size > 0u && vr.addr != NULL) {
            size_t esz = (size_t)vr.type->base->size;
            uint64_t count = vr.type->array_len > 0u ? vr.type->array_len : (vr.size / esz);
            if (count > 64u) { count = 64u; }
            for (uint64_t i = 0u; i < count; i++) {
                if ((size_t)(i * esz) + esz > vr.size) { break; }
                char idx_name[32];
                (void)snprintf(idx_name, sizeof(idx_name), "[%llu]", (unsigned long long)i);
                dap_emit_var_item(d, &body, &first, idx_name, vr.type->base,
                                  vr.addr + (size_t)(i * esz), esz);
            }
        }
    }

    (void)zeus_buf_push_str(&body, "]}");
    dap_send_response(d, req_seq, "variables", true, NULL, (const char *)body.data, body.len);
    zeus_buf_free(&body);
}

static void handle_evaluate(DapServer *d, int64_t req_seq, const ZeusJsonVal *args) {
    const char *expr = zeus_json_get_str(args, "expression");
    int64_t fid = zeus_json_get_i64(args, "frameId", 1);
    if (expr == NULL || expr[0] == '\0') {
        dap_send_response(d, req_seq, "evaluate", false, "empty expression", NULL, 0u);
        return;
    }
    const ZeusInterpDebugFrame *fr = NULL;
    if (d->cur_frame_count > 0u) {
        if (fid >= 1 && fid <= (int64_t)UINT32_MAX && (uint32_t)fid <= d->cur_frame_count) {
            fr = &d->cur_frames[d->cur_frame_count - (uint32_t)fid];
        } else if (zeus_json_obj_get(args, "frameId") == NULL) {
            fr = &d->cur_frames[d->cur_frame_count - 1u];
        } else {
            dap_send_response(d, req_seq, "evaluate", false, "invalid frameId", NULL, 0u);
            return;
        }
    }

    ZeusBuf val_s, type_s;
    zeus_buf_init(&val_s);
    zeus_buf_init(&type_s);
    uint32_t vref = 0u;
    bool ok = false;

    const ZeusType *ty = NULL;
    const uint8_t *addr = NULL;
    size_t sz = 0u;
    if (dap_eval_path_fast(d, fr, expr, &ty, &addr, &sz)) {
        zeus_repl_pretty_value(NULL, d->ctx, ty, addr, sz, false, true, &val_s);
        zeus_repl_format_type_name(&type_s, ty);
        vref = dap_child_ref_for_val(d, ty, addr, sz);
        ok = true;
    } else if (dap_eval_general_c(d, fr, expr, &val_s, &type_s)) {
        ok = true;
    }

    if (!ok) {
        zeus_buf_free(&val_s);
        zeus_buf_free(&type_s);
        dap_send_response(d, req_seq, "evaluate", false, "cannot evaluate expression", NULL, 0u);
        return;
    }

    ZeusBuf body;
    zeus_buf_init(&body);
    (void)zeus_buf_push_str(&body, "{\"result\":");
    (void)zeus_json_buf_strn(&body, val_s.data != NULL ? (const char *)val_s.data : "", val_s.len);
    (void)zeus_buf_push_str(&body, ",\"type\":");
    (void)zeus_json_buf_strn(&body, type_s.data != NULL ? (const char *)type_s.data : "", type_s.len);
    char rbuf[64];
    (void)snprintf(rbuf, sizeof(rbuf), ",\"variablesReference\":%u}", vref);
    (void)zeus_buf_push_str(&body, rbuf);
    dap_send_response(d, req_seq, "evaluate", true, NULL, (const char *)body.data, body.len);
    zeus_buf_free(&body);
    zeus_buf_free(&val_s);
    zeus_buf_free(&type_s);
}

/* =========================================================================
 * VM Debug Hook Callback (Nested DAP Request Pump While Paused)
 * ========================================================================= */

static ZeusInterpDebugAction dap_debug_hook(ZeusInterpModule *im, ZeusInterpDebugEvent ev,
                                           const char *trap_msg,
                                           const ZeusInterpDebugFrame *frames, uint32_t frame_count,
                                           void *userdata) {
    (void)im;
    DapServer *d = (DapServer *)userdata;
    if (d == NULL || d->disconnected || frame_count == 0u) {
        return ZEUS_DBG_ACT_TERMINATE;
    }

    const ZeusInterpDebugFrame *top = &frames[frame_count - 1u];
    const char *stop_reason = NULL;
    const char *stop_desc = NULL;

    if (ev == ZEUS_DBG_EV_TRAP || ev == ZEUS_DBG_EV_LIMIT) {
        stop_reason = "exception";
        stop_desc = trap_msg != NULL ? trap_msg : "runtime trap";
    } else {
        /* Line event */
        if (d->step_mode == DAP_STEP_ENTRY) {
            stop_reason = "entry";
        } else if (dap_hits_breakpoint(d, top->src_file, top->line)) {
            stop_reason = "breakpoint";
        } else if (d->step_mode == DAP_STEP_IN) {
            stop_reason = "step";
        } else if (d->step_mode == DAP_STEP_OVER && frame_count <= d->step_target_depth) {
            stop_reason = "step";
        } else if (d->step_mode == DAP_STEP_OUT && frame_count < d->step_target_depth) {
            stop_reason = "step";
        } else {
            return ZEUS_DBG_ACT_CONTINUE;
        }
    }

    dap_flush_stdout(d);
    d->cur_frames = frames;
    d->cur_frame_count = frame_count;
    dap_clear_var_refs(d);

    /* Emit DAP stopped event */
    {
        ZeusBuf eb;
        zeus_buf_init(&eb);
        (void)zeus_buf_push_str(&eb, "{\"reason\":");
        (void)zeus_json_buf_str(&eb, stop_reason);
        if (stop_desc != NULL) {
            (void)zeus_buf_push_str(&eb, ",\"description\":");
            (void)zeus_json_buf_str(&eb, stop_desc);
            (void)zeus_buf_push_str(&eb, ",\"text\":");
            (void)zeus_json_buf_str(&eb, stop_desc);
        }
        (void)zeus_buf_push_str(&eb, ",\"threadId\":1,\"allThreadsStopped\":true}");
        dap_send_event(d, "stopped", (const char *)eb.data, eb.len);
        zeus_buf_free(&eb);
    }

    /* Pump DAP requests until client resumes or terminates */
    ZeusBuf msg_body;
    zeus_buf_init(&msg_body);
    ZeusArena msg_arena;
    zeus_arena_init(&msg_arena, 8u * 1024u);
    ZeusInterpDebugAction action = ZEUS_DBG_ACT_TERMINATE;

    while (zeus_jsonrpc_read_message(stdin, &msg_body)) {
        zeus_arena_reset(&msg_arena);
        ZeusJsonVal *msg = NULL;
        if (!zeus_json_parse(&msg_arena, (const char *)msg_body.data, msg_body.len, &msg) ||
            msg == NULL || msg->kind != ZEUS_JSON_OBJECT) {
            continue;
        }
        const char *cmd = zeus_json_get_str(msg, "command");
        int64_t rseq = zeus_json_get_i64(msg, "seq", 0);
        const ZeusJsonVal *args = zeus_json_obj_get(msg, "arguments");
        if (cmd == NULL) { continue; }

        if (strcmp(cmd, "threads") == 0) {
            static const char k_th[] = "{\"threads\":[{\"id\":1,\"name\":\"main\"}]}";
            dap_send_response(d, rseq, cmd, true, NULL, k_th, sizeof(k_th) - 1u);
        } else if (strcmp(cmd, "stackTrace") == 0) {
            handle_stack_trace(d, rseq);
        } else if (strcmp(cmd, "scopes") == 0) {
            handle_scopes(d, rseq, args);
        } else if (strcmp(cmd, "variables") == 0) {
            handle_variables(d, rseq, args);
        } else if (strcmp(cmd, "evaluate") == 0) {
            handle_evaluate(d, rseq, args);
        } else if (strcmp(cmd, "setBreakpoints") == 0) {
            handle_set_breakpoints(d, rseq, args);
        } else if (strcmp(cmd, "configurationDone") == 0) {
            dap_send_response(d, rseq, cmd, false, "already configured", NULL, 0u);
        } else if (strcmp(cmd, "pause") == 0) {
            dap_send_response(d, rseq, cmd, true, NULL, NULL, 0u);
        } else if (strcmp(cmd, "continue") == 0) {
            d->step_mode = DAP_STEP_RUN;
            static const char k_cont[] = "{\"allThreadsContinued\":true}";
            dap_send_response(d, rseq, cmd, true, NULL, k_cont, sizeof(k_cont) - 1u);
            action = (ev == ZEUS_DBG_EV_LINE) ? ZEUS_DBG_ACT_CONTINUE : ZEUS_DBG_ACT_TERMINATE;
            break;
        } else if (strcmp(cmd, "next") == 0) {
            d->step_mode = DAP_STEP_OVER;
            d->step_target_depth = frame_count;
            dap_send_response(d, rseq, cmd, true, NULL, NULL, 0u);
            action = (ev == ZEUS_DBG_EV_LINE) ? ZEUS_DBG_ACT_CONTINUE : ZEUS_DBG_ACT_TERMINATE;
            break;
        } else if (strcmp(cmd, "stepIn") == 0) {
            d->step_mode = DAP_STEP_IN;
            dap_send_response(d, rseq, cmd, true, NULL, NULL, 0u);
            action = (ev == ZEUS_DBG_EV_LINE) ? ZEUS_DBG_ACT_CONTINUE : ZEUS_DBG_ACT_TERMINATE;
            break;
        } else if (strcmp(cmd, "stepOut") == 0) {
            d->step_mode = DAP_STEP_OUT;
            d->step_target_depth = frame_count;
            dap_send_response(d, rseq, cmd, true, NULL, NULL, 0u);
            action = (ev == ZEUS_DBG_EV_LINE) ? ZEUS_DBG_ACT_CONTINUE : ZEUS_DBG_ACT_TERMINATE;
            break;
        } else if (strcmp(cmd, "terminate") == 0 || strcmp(cmd, "disconnect") == 0) {
            d->disconnected = true;
            d->terminated = true;
            dap_send_response(d, rseq, cmd, true, NULL, NULL, 0u);
            action = ZEUS_DBG_ACT_TERMINATE;
            break;
        } else {
            dap_send_response(d, rseq, cmd, true, NULL, NULL, 0u);
        }
    }

    d->cur_frames = NULL;
    d->cur_frame_count = 0u;
    dap_clear_var_refs(d);
    zeus_arena_free(&msg_arena);
    zeus_buf_free(&msg_body);
    return action;
}

/* =========================================================================
 * Native OS Debugging Support for `zeus dap`
 * ========================================================================= */

static void dap_nat_clear_vrefs(DapServer *d) {
    d->nat_vref_count = 0u;
}

static void dap_nat_clear_snaps(DapServer *d) {
    d->nat_snap_count = 0u;
    d->nat_next_frame_id = 1u;
}

static DapNatThreadSnap *dap_nat_get_thread_snap(DapServer *d, uint64_t tid) {
    if (d == NULL || d->nat.target == NULL || !dbg_target_is_alive(d->nat.target)) {
        return NULL;
    }
    if (tid == 0u) {
        tid = d->nat_stopped_tid != 0u ? d->nat_stopped_tid : dbg_target_current_thread(d->nat.target);
    }
    for (size_t i = 0u; i < d->nat_snap_count; i++) {
        if (d->nat_snaps[i].tid == tid) {
            return &d->nat_snaps[i];
        }
    }

    uint64_t saved_tid = dbg_target_current_thread(d->nat.target);
    if (tid != 0u && tid != saved_tid) {
        if (!dbg_target_select_thread(d->nat.target, tid)) {
            return NULL;
        }
    }
    nat_session_unwind(&d->nat);

    if (d->nat_snap_count >= d->nat_snap_cap) {
        size_t nc = d->nat_snap_cap != 0u ? (d->nat_snap_cap * 2u) : 8u;
        DapNatThreadSnap *ns = (DapNatThreadSnap *)zeus_realloc_array(
            d->nat_snaps, nc, sizeof(DapNatThreadSnap));
        if (ns == NULL) {
            if (saved_tid != 0u && tid != saved_tid) {
                (void)dbg_target_select_thread(d->nat.target, saved_tid);
            }
            return NULL;
        }
        d->nat_snaps = ns;
        d->nat_snap_cap = nc;
    }
    DapNatThreadSnap *snap = &d->nat_snaps[d->nat_snap_count++];
    memset(snap, 0, sizeof(*snap));
    snap->tid = tid;
    snap->regs = d->nat.regs;
    snap->frame_count = d->nat.frame_count;
    if (snap->frame_count > 64u) { snap->frame_count = 64u; }
    if (snap->frame_count > 0u) {
        memcpy(snap->frames, d->nat.frames, snap->frame_count * sizeof(NatFrame));
    }
    if (d->nat_next_frame_id == 0u) { d->nat_next_frame_id = 1u; }
    snap->base_frame_id = d->nat_next_frame_id;
    d->nat_next_frame_id += (snap->frame_count > 0u) ? (uint32_t)snap->frame_count : 1u;

    if (saved_tid != 0u && tid != saved_tid) {
        (void)dbg_target_select_thread(d->nat.target, saved_tid);
    }
    return snap;
}

static bool dap_nat_find_frame_by_id(DapServer *d, int64_t fid,
                                     DapNatThreadSnap **out_snap, uint32_t *out_local_idx) {
    if (fid < 1 || fid > (int64_t)UINT32_MAX) { return false; }
    uint32_t ufid = (uint32_t)fid;
    for (size_t i = 0u; i < d->nat_snap_count; i++) {
        DapNatThreadSnap *s = &d->nat_snaps[i];
        if (ufid >= s->base_frame_id && ufid < s->base_frame_id + (uint32_t)s->frame_count) {
            *out_snap = s;
            *out_local_idx = ufid - s->base_frame_id;
            return true;
        }
    }
    /* Fallback: ensure primary stopped thread snapshot is populated */
    DapNatThreadSnap *prim = dap_nat_get_thread_snap(d, d->nat_stopped_tid);
    if (prim != NULL && ufid >= prim->base_frame_id &&
        ufid < prim->base_frame_id + (uint32_t)prim->frame_count) {
        *out_snap = prim;
        *out_local_idx = ufid - prim->base_frame_id;
        return true;
    }
    return false;
}

static void dap_nat_activate_snap(DapServer *d, const DapNatThreadSnap *snap) {
    if (d == NULL || snap == NULL) { return; }
    d->nat.regs = snap->regs;
    d->nat.frame_count = snap->frame_count;
    if (snap->frame_count > 0u) {
        memcpy(d->nat.frames, snap->frames, snap->frame_count * sizeof(NatFrame));
    }
}

static uint32_t dap_nat_alloc_vref(DapServer *d, DapNatVarRefKind kind, uint64_t tid,
                                   uint32_t frame_idx, const DbgType *ty, uint64_t addr) {
    if (d->nat_vref_count >= DAP_MAX_VAR_REFS) { return 0u; }
    if (d->nat_vref_count >= d->nat_vref_cap) {
        uint32_t nc = d->nat_vref_cap != 0u ? (d->nat_vref_cap * 2u) : 32u;
        if (nc > DAP_MAX_VAR_REFS) { nc = DAP_MAX_VAR_REFS; }
        DapNatVarRef *nr = (DapNatVarRef *)zeus_realloc_array(
            d->nat_vrefs, (size_t)nc, sizeof(DapNatVarRef));
        if (nr == NULL) { return 0u; }
        d->nat_vrefs = nr;
        d->nat_vref_cap = nc;
    }
    DapNatVarRef *vr = &d->nat_vrefs[d->nat_vref_count++];
    vr->kind = kind;
    vr->tid = tid;
    vr->frame_idx = frame_idx;
    vr->type = ty;
    vr->addr = addr;
    return d->nat_vref_count; /* 1-based handle */
}

static uint32_t dap_nat_child_ref(DapServer *d, const DbgType *ty, uint64_t addr,
                                  bool in_reg, uint64_t reg_val) {
    if (ty == NULL) { return 0u; }
    if (ty->kind == DBG_TY_TYPEDEF && ty->ref_type_off != 0u) {
        ty = nat_unwrap_type(&d->nat.dw, ty->ref_type_off);
    }
    if (ty == NULL) { return 0u; }
    if (ty->kind == DBG_TY_PTR && ty->ref_type_off != 0u) {
        const DbgType *pt = nat_unwrap_type(&d->nat.dw, ty->ref_type_off);
        if (pt != NULL && (pt->kind == DBG_TY_STRUCT || pt->kind == DBG_TY_UNION) &&
            pt->member_count > 0u) {
            uint64_t pval = reg_val;
            if (!in_reg) {
                if (addr == 0u || !dbg_target_read_mem(d->nat.target, addr, &pval, 8u)) {
                    return 0u;
                }
            }
            if (pval != 0u) {
                return dap_nat_alloc_vref(d, DAP_NVREF_STRUCT, 0u, 0u, pt, pval);
            }
        }
        return 0u;
    }
    if (in_reg || addr == 0u) { return 0u; }
    if ((ty->kind == DBG_TY_STRUCT || ty->kind == DBG_TY_UNION) && ty->member_count > 0u) {
        return dap_nat_alloc_vref(d, DAP_NVREF_STRUCT, 0u, 0u, ty, addr);
    }
    if (ty->kind == DBG_TY_ARRAY && ty->array_len > 0u) {
        return dap_nat_alloc_vref(d, DAP_NVREF_ARRAY, 0u, 0u, ty, addr);
    }
    return 0u;
}

static void dap_nat_emit_var_item(DapServer *d, ZeusBuf *out, bool *first,
                                  const char *name, const DbgType *ty, uint64_t type_off,
                                  uint64_t addr, bool in_reg, uint64_t reg_val, bool valid) {
    if (!*first) { (void)zeus_buf_push_u8(out, ','); }
    *first = false;

    ZeusBuf val_s;
    zeus_buf_init(&val_s);
    char tbuf[64];
    if (type_off != 0u) {
        nat_type_label(&d->nat.dw, type_off, tbuf, sizeof(tbuf));
    } else if (ty != NULL) {
        nat_type_label(&d->nat.dw, ty->die_off, tbuf, sizeof(tbuf));
    } else {
        (void)snprintf(tbuf, sizeof(tbuf), "uint64_t");
    }
    uint32_t child_ref = 0u;
    if (valid) {
        nat_format_value(&d->nat, ty, addr, in_reg, reg_val, 0, &val_s);
        child_ref = dap_nat_child_ref(d, ty, addr, in_reg, reg_val);
    } else {
        (void)zeus_buf_push_str(&val_s, "<optimized out>");
    }

    (void)zeus_buf_push_str(out, "{\"name\":");
    (void)zeus_json_buf_str(out, name != NULL ? name : "");
    (void)zeus_buf_push_str(out, ",\"value\":");
    (void)zeus_json_buf_strn(out, val_s.data != NULL ? (const char *)val_s.data : "", val_s.len);
    (void)zeus_buf_push_str(out, ",\"type\":");
    (void)zeus_json_buf_str(out, tbuf);
    char rbuf[64];
    (void)snprintf(rbuf, sizeof(rbuf), ",\"variablesReference\":%u}", child_ref);
    (void)zeus_buf_push_str(out, rbuf);
    zeus_buf_free(&val_s);
}

static void dap_nat_emit_reg_item(ZeusBuf *out, bool *first, const char *name, uint64_t val) {
    if (!*first) { (void)zeus_buf_push_u8(out, ','); }
    *first = false;
    char vbuf[64];
    (void)snprintf(vbuf, sizeof(vbuf), "0x%016" PRIx64, val);
    (void)zeus_buf_push_str(out, "{\"name\":");
    (void)zeus_json_buf_str(out, name);
    (void)zeus_buf_push_str(out, ",\"value\":");
    (void)zeus_json_buf_str(out, vbuf);
    (void)zeus_buf_push_str(out, ",\"type\":\"uint64_t\",\"variablesReference\":0}");
}

static void dap_nat_output_cb(const char *data, size_t len, void *ud) {
    DapServer *d = (DapServer *)ud;
    if (d == NULL || data == NULL || len == 0u) { return; }
    ZeusBuf b;
    zeus_buf_init(&b);
    (void)zeus_buf_push_str(&b, "{\"category\":\"stdout\",\"output\":");
    (void)zeus_json_buf_strn(&b, data, len);
    (void)zeus_buf_push_u8(&b, '}');
    dap_send_event(d, "output", (const char *)b.data, b.len);
    zeus_buf_free(&b);
}

static void dap_nat_cleanup(DapServer *d) {
    for (size_t i = 0u; i < d->nat_bp_count; i++) {
        free(d->nat_bps[i].file);
        free(d->nat_bps[i].cond);
    }
    free(d->nat_bps);
    d->nat_bps = NULL;
    d->nat_bp_count = 0u;
    d->nat_bp_cap = 0u;

    free(d->nat_vrefs);
    d->nat_vrefs = NULL;
    d->nat_vref_count = 0u;
    d->nat_vref_cap = 0u;

    free(d->nat_snaps);
    d->nat_snaps = NULL;
    d->nat_snap_count = 0u;
    d->nat_snap_cap = 0u;
    d->nat_next_frame_id = 1u;
    d->nat_stopped_tid = 0u;

    free(d->remote_addr);
    d->remote_addr = NULL;

    if (d->nat.target != NULL) {
        dbg_target_free(d->nat.target);
        d->nat.target = NULL;
    }
    dbg_dwarf_free(&d->nat.dw);
    memset(&d->nat, 0, sizeof(d->nat));
    d->native_mode = false;
    d->is_attach = false;
}

static uint64_t dap_nat_primary_tid(DapServer *d, uint64_t hint_tid) {
    if (hint_tid != 0u) { return hint_tid; }
    if (d->nat.target != NULL) {
        uint64_t tids[4];
        if (dbg_target_list_threads(d->nat.target, tids, 4u) > 0u && tids[0] != 0u) {
            return tids[0];
        }
    }
    return 1u;
}

static void dap_nat_emit_stop(DapServer *d, const DbgStopInfo *st, const char *override_reason) {
    if (st->kind == DBG_STOP_EXITED || d->nat.target == NULL || !dbg_target_is_alive(d->nat.target)) {
        char ebuf[64];
        int n = snprintf(ebuf, sizeof(ebuf), "{\"exitCode\":%d}", st->code);
        dap_send_event(d, "exited", ebuf, n > 0 ? (size_t)n : 0u);
        dap_send_event(d, "terminated", "{}", 2u);
        d->terminated = true;
        return;
    }
    dap_nat_clear_vrefs(d);
    dap_nat_clear_snaps(d);
    uint64_t tid = dap_nat_primary_tid(d, st->tid);
    d->nat_stopped_tid = tid;
    (void)dap_nat_get_thread_snap(d, tid);

    const char *reason = override_reason;
    if (reason == NULL) {
        switch (st->kind) {
        case DBG_STOP_BREAKPOINT: reason = "breakpoint"; break;
        case DBG_STOP_WATCHPOINT: reason = "data breakpoint"; break;
        case DBG_STOP_STEP:       reason = "step"; break;
        case DBG_STOP_SIGNAL:     reason = "exception"; break;
        default:                  reason = "pause"; break;
        }
    }
    ZeusBuf eb;
    zeus_buf_init(&eb);
    (void)zeus_buf_push_str(&eb, "{\"reason\":");
    (void)zeus_json_buf_str(&eb, reason);
    if (st->reason[0] != '\0' && st->kind == DBG_STOP_SIGNAL) {
        (void)zeus_buf_push_str(&eb, ",\"description\":");
        (void)zeus_json_buf_str(&eb, st->reason);
    }
    char tbuf[96];
    (void)snprintf(tbuf, sizeof(tbuf), ",\"threadId\":%" PRIu64 ",\"allThreadsStopped\":true}", tid);
    (void)zeus_buf_push_str(&eb, tbuf);
    dap_send_event(d, "stopped", (const char *)eb.data, eb.len);
    zeus_buf_free(&eb);
}

static const DapNatBp *dap_nat_find_bp_at_pc(const DapServer *d, uint64_t pc) {
    for (size_t i = 0u; i < d->nat_bp_count; i++) {
        if (d->nat_bps[i].addr == pc) { return &d->nat_bps[i]; }
    }
    return NULL;
}

static bool dap_nat_continue_loop(DapServer *d, DbgStopInfo *out_st) {
    memset(out_st, 0, sizeof(*out_st));
    for (int guard = 0; guard < 100000; guard++) {
        if (!dbg_target_continue(d->nat.target, out_st)) { return false; }
        if (out_st->kind != DBG_STOP_BREAKPOINT) { return true; }
        nat_session_unwind(&d->nat);
        const DapNatBp *bp = (d->nat.frame_count > 0u)
                                 ? dap_nat_find_bp_at_pc(d, d->nat.frames[0].pc)
                                 : NULL;
        if (bp != NULL && bp->cond != NULL && bp->cond[0] != '\0') {
            bool cond_ok = false;
            if (nat_eval_cond_truthy(&d->nat, 0u, bp->cond, &cond_ok) && !cond_ok) {
                continue;
            }
        }
        return true;
    }
    return true;
}

static void handle_nat_set_breakpoints(DapServer *d, int64_t req_seq, const ZeusJsonVal *args) {
    const ZeusJsonVal *src = zeus_json_obj_get(args, "source");
    const char *path = zeus_json_get_str(src, "path");
    if (path == NULL) { path = zeus_json_get_str(src, "name"); }

    /* Remove existing native breakpoints for this file */
    size_t dst = 0u;
    for (size_t i = 0u; i < d->nat_bp_count; i++) {
        if (path != NULL && d->nat_bps[i].file != NULL && dap_paths_match(d->nat_bps[i].file, path)) {
            if (d->nat.target != NULL && dbg_target_is_alive(d->nat.target) && d->nat_bps[i].addr != 0u) {
                (void)dbg_target_clear_sw_bp(d->nat.target, d->nat_bps[i].addr);
            }
            free(d->nat_bps[i].file);
            free(d->nat_bps[i].cond);
        } else {
            d->nat_bps[dst++] = d->nat_bps[i];
        }
    }
    d->nat_bp_count = dst;

    ZeusBuf body;
    zeus_buf_init(&body);
    (void)zeus_buf_push_str(&body, "{\"breakpoints\":[");

    const ZeusJsonVal *bps_arr = zeus_json_obj_get(args, "breakpoints");
    if (bps_arr != NULL && bps_arr->kind == ZEUS_JSON_ARRAY) {
        size_t i = 0u;
        for (const ZeusJsonElem *el = bps_arr->arr.head; el != NULL; el = el->next, i++) {
            const ZeusJsonVal *bp = el->val;
            int64_t raw_line = zeus_json_get_i64(bp, "line", 0);
            const char *cond = zeus_json_get_str(bp, "condition");
            uint32_t req_line = (raw_line > 0 && raw_line <= (int64_t)UINT32_MAX)
                                    ? (uint32_t)raw_line
                                    : 0u;
            bool verified = false;
            uint32_t resolved_line = req_line;
            uint64_t rt_addr = 0u;

            if (req_line > 0u && d->nat.has_dw && d->nat.target != NULL &&
                dbg_target_is_alive(d->nat.target)) {
                uint64_t link_addr = 0u;
                const char *rf = NULL;
                uint32_t rl = 0u;
                if (dbg_dwarf_line_to_addr(&d->nat.dw, path, req_line, &link_addr, &rf, &rl)) {
                    rt_addr = link_addr + d->nat.slide;
                    resolved_line = rl;
                    if (dbg_target_set_sw_bp(d->nat.target, rt_addr)) {
                        verified = true;
                        if (d->nat_bp_count < DAP_MAX_BREAKPOINTS) {
                            if (d->nat_bp_count >= d->nat_bp_cap) {
                                size_t nc = d->nat_bp_cap != 0u ? (d->nat_bp_cap * 2u) : 16u;
                                if (nc > DAP_MAX_BREAKPOINTS) { nc = DAP_MAX_BREAKPOINTS; }
                                DapNatBp *nb = (DapNatBp *)zeus_realloc_array(
                                    d->nat_bps, nc, sizeof(DapNatBp));
                                if (nb != NULL) { d->nat_bps = nb; d->nat_bp_cap = nc; }
                            }
                            if (d->nat_bp_count < d->nat_bp_cap) {
                                d->nat_bps[d->nat_bp_count].file = dap_strdup(path != NULL ? path : "");
                                d->nat_bps[d->nat_bp_count].line = resolved_line;
                                d->nat_bps[d->nat_bp_count].addr = rt_addr;
                                d->nat_bps[d->nat_bp_count].cond = (cond != NULL && cond[0] != '\0')
                                                                       ? dap_strdup(cond)
                                                                       : NULL;
                                d->nat_bp_count++;
                            }
                        }
                    }
                }
            }

            if (i > 0u) { (void)zeus_buf_push_u8(&body, ','); }
            char bbuf[160];
            if (verified && rt_addr != 0u) {
                (void)snprintf(bbuf, sizeof(bbuf),
                               "{\"verified\":true,\"line\":%u,\"instructionReference\":\"0x%" PRIx64 "\"}",
                               resolved_line, rt_addr);
            } else {
                (void)snprintf(bbuf, sizeof(bbuf), "{\"verified\":false,\"line\":%u}", resolved_line);
            }
            (void)zeus_buf_push_str(&body, bbuf);
        }
    }
    (void)zeus_buf_push_str(&body, "]}");
    dap_send_response(d, req_seq, "setBreakpoints", true, NULL, (const char *)body.data, body.len);
    zeus_buf_free(&body);
}

static void handle_nat_threads(DapServer *d, int64_t req_seq) {
    uint64_t tids[64];
    size_t nt = (d->nat.target != NULL && dbg_target_is_alive(d->nat.target))
                    ? dbg_target_list_threads(d->nat.target, tids, 64u)
                    : 0u;
    ZeusBuf body;
    zeus_buf_init(&body);
    (void)zeus_buf_push_str(&body, "{\"threads\":[");
    if (nt == 0u) {
        (void)zeus_buf_push_str(&body, "{\"id\":1,\"name\":\"main\"}");
    } else {
        for (size_t i = 0u; i < nt; i++) {
            if (i > 0u) { (void)zeus_buf_push_u8(&body, ','); }
            char tbuf[96];
            (void)snprintf(tbuf, sizeof(tbuf),
                           "{\"id\":%" PRIu64 ",\"name\":\"thread 0x%" PRIx64 "\"}",
                           tids[i], tids[i]);
            (void)zeus_buf_push_str(&body, tbuf);
        }
    }
    (void)zeus_buf_push_str(&body, "]}");
    dap_send_response(d, req_seq, "threads", true, NULL, (const char *)body.data, body.len);
    zeus_buf_free(&body);
}

static void handle_nat_stack_trace(DapServer *d, int64_t req_seq, const ZeusJsonVal *args) {
    int64_t raw_tid = zeus_json_get_i64(args, "threadId", 0);
    int64_t start_fr = zeus_json_get_i64(args, "startFrame", 0);
    int64_t levels = zeus_json_get_i64(args, "levels", 0);
    uint64_t tid = (raw_tid > 0) ? (uint64_t)raw_tid : d->nat_stopped_tid;

    DapNatThreadSnap *snap = dap_nat_get_thread_snap(d, tid);
    size_t total = snap != NULL ? snap->frame_count : 0u;
    size_t s_idx = (start_fr > 0 && (size_t)start_fr < total) ? (size_t)start_fr : 0u;
    size_t end_idx = total;
    if (levels > 0 && s_idx + (size_t)levels < end_idx) {
        end_idx = s_idx + (size_t)levels;
    }

    ZeusBuf body;
    zeus_buf_init(&body);
    (void)zeus_buf_push_str(&body, "{\"stackFrames\":[");
    bool first = true;
    for (size_t idx = s_idx; idx < end_idx; idx++) {
        const NatFrame *fr = &snap->frames[idx];
        if (!first) { (void)zeus_buf_push_u8(&body, ','); }
        first = false;
        const char *fname = fr->sym_name != NULL ? fr->sym_name : "<unknown>";
        char fhdr[96];
        (void)snprintf(fhdr, sizeof(fhdr), "{\"id\":%u,\"name\":",
                       snap->base_frame_id + (uint32_t)idx);
        (void)zeus_buf_push_str(&body, fhdr);
        (void)zeus_json_buf_str(&body, fname);
        if (fr->src_file != NULL && fr->src_file[0] != '\0') {
            (void)zeus_buf_push_str(&body, ",\"source\":{\"name\":");
            (void)zeus_json_buf_str(&body, dap_basename(fr->src_file));
            (void)zeus_buf_push_str(&body, ",\"path\":");
            (void)zeus_json_buf_str(&body, fr->src_file);
            (void)zeus_buf_push_u8(&body, '}');
        }
        char lbuf[128];
        (void)snprintf(lbuf, sizeof(lbuf),
                       ",\"line\":%u,\"column\":1,\"instructionPointerReference\":\"0x%" PRIx64 "\"}",
                       fr->src_line, fr->pc);
        (void)zeus_buf_push_str(&body, lbuf);
    }
    char foot[64];
    (void)snprintf(foot, sizeof(foot), "],\"totalFrames\":%zu}", total);
    (void)zeus_buf_push_str(&body, foot);
    dap_send_response(d, req_seq, "stackTrace", true, NULL, (const char *)body.data, body.len);
    zeus_buf_free(&body);
}

static void handle_nat_scopes(DapServer *d, int64_t req_seq, const ZeusJsonVal *args) {
    int64_t fid = zeus_json_get_i64(args, "frameId", 1);
    DapNatThreadSnap *snap = NULL;
    uint32_t fi = 0u;
    if (!dap_nat_find_frame_by_id(d, fid, &snap, &fi)) {
        dap_send_response(d, req_seq, "scopes", false, "invalid frameId", NULL, 0u);
        return;
    }
    uint32_t loc_ref = dap_nat_alloc_vref(d, DAP_NVREF_LOCALS, snap->tid, fi, NULL, 0u);
    uint32_t reg_ref = dap_nat_alloc_vref(d, DAP_NVREF_REGISTERS, snap->tid, fi, NULL, 0u);
    char body[256];
    int n = snprintf(body, sizeof(body),
                     "{\"scopes\":["
                     "{\"name\":\"Locals\",\"variablesReference\":%u,\"expensive\":false},"
                     "{\"name\":\"Registers\",\"variablesReference\":%u,\"expensive\":false}"
                     "]}",
                     loc_ref, reg_ref);
    dap_send_response(d, req_seq, "scopes", true, NULL, body, n > 0 ? (size_t)n : 0u);
}

static void handle_nat_variables(DapServer *d, int64_t req_seq, const ZeusJsonVal *args) {
    int64_t raw_vref = zeus_json_get_i64(args, "variablesReference", 0);
    uint32_t vref = (raw_vref >= 0 && raw_vref <= (int64_t)UINT32_MAX) ? (uint32_t)raw_vref : 0u;
    ZeusBuf body;
    zeus_buf_init(&body);
    (void)zeus_buf_push_str(&body, "{\"variables\":[");
    bool first = true;

    if (vref >= 1u && vref <= d->nat_vref_count && d->nat.target != NULL) {
        DapNatVarRef vr = d->nat_vrefs[vref - 1u];
        if (vr.kind == DAP_NVREF_LOCALS) {
            DapNatThreadSnap *snap = dap_nat_get_thread_snap(d, vr.tid);
            if (snap != NULL && (size_t)vr.frame_idx < snap->frame_count) {
                dap_nat_activate_snap(d, snap);
                const NatFrame *fr = &d->nat.frames[vr.frame_idx];
                if (fr->dfunc != NULL) {
                    for (size_t i = 0u; i < fr->dfunc->var_count; i++) {
                        const DbgVar *v = &fr->dfunc->vars[i];
                        uint64_t va = 0u, rv = 0u;
                        bool ir = false;
                        bool ok = nat_session_resolve_var(&d->nat, vr.frame_idx, v, &va, &rv, &ir);
                        const DbgType *ty = nat_unwrap_type(&d->nat.dw, v->type_off);
                        dap_nat_emit_var_item(d, &body, &first, v->name, ty, v->type_off,
                                              va, ir, rv, ok);
                    }
                }
            }
        } else if (vr.kind == DAP_NVREF_REGISTERS) {
            DapNatThreadSnap *snap = dap_nat_get_thread_snap(d, vr.tid);
            const DbgRegs *r = (snap != NULL) ? &snap->regs : &d->nat.regs;
            dap_nat_emit_reg_item(&body, &first, "pc", r->pc);
            dap_nat_emit_reg_item(&body, &first, "sp", r->sp);
            dap_nat_emit_reg_item(&body, &first, "fp", r->fp);
            if (r->arch == DBG_ARCH_ARM64 || r->arch == DBG_ARCH_RISCV64) {
                dap_nat_emit_reg_item(&body, &first, "lr", r->lr);
            }
            if (r->arch == DBG_ARCH_X86_64) {
                static const char *const kX64[16] = {
                    "rax", "rdx", "rcx", "rbx", "rsi", "rdi", "rbp", "rsp",
                    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"
                };
                for (int i = 0; i < 16; i++) {
                    dap_nat_emit_reg_item(&body, &first, kX64[i], r->gpr[i]);
                }
            } else {
                int nregs = (r->arch == DBG_ARCH_RISCV64) ? 32 : 31;
                for (int i = 0; i < nregs; i++) {
                    char rn[16];
                    (void)snprintf(rn, sizeof(rn), "x%d", i);
                    dap_nat_emit_reg_item(&body, &first, rn, r->gpr[i]);
                }
            }
        } else if (vr.kind == DAP_NVREF_STRUCT && vr.type != NULL && vr.addr != 0u) {
            for (size_t i = 0u; i < vr.type->member_count; i++) {
                const DbgMember *m = &vr.type->members[i];
                const DbgType *mt = nat_unwrap_type(&d->nat.dw, m->type_off);
                dap_nat_emit_var_item(d, &body, &first,
                                      m->name != NULL ? m->name : "?",
                                      mt, m->type_off,
                                      vr.addr + (uint64_t)m->offset, false, 0u, true);
            }
        } else if (vr.kind == DAP_NVREF_ARRAY && vr.type != NULL && vr.addr != 0u) {
            const DbgType *et = nat_unwrap_type(&d->nat.dw, vr.type->ref_type_off);
            uint32_t esz = nat_type_size(&d->nat.dw, et);
            uint64_t count = vr.type->array_len;
            if (count > 64u) { count = 64u; }
            for (uint64_t i = 0u; i < count; i++) {
                char idx_name[32];
                (void)snprintf(idx_name, sizeof(idx_name), "[%" PRIu64 "]", i);
                dap_nat_emit_var_item(d, &body, &first, idx_name, et, vr.type->ref_type_off,
                                      vr.addr + i * (uint64_t)esz, false, 0u, true);
            }
        }
    }

    (void)zeus_buf_push_str(&body, "]}");
    dap_send_response(d, req_seq, "variables", true, NULL, (const char *)body.data, body.len);
    zeus_buf_free(&body);
}

static void handle_nat_evaluate(DapServer *d, int64_t req_seq, const ZeusJsonVal *args) {
    const char *expr = zeus_json_get_str(args, "expression");
    int64_t fid = zeus_json_get_i64(args, "frameId", 1);
    if (expr == NULL || expr[0] == '\0') {
        dap_send_response(d, req_seq, "evaluate", false, "empty expression", NULL, 0u);
        return;
    }
    size_t fi = 0u;
    if (zeus_json_obj_get(args, "frameId") != NULL) {
        DapNatThreadSnap *snap = NULL;
        uint32_t local_idx = 0u;
        if (!dap_nat_find_frame_by_id(d, fid, &snap, &local_idx)) {
            dap_send_response(d, req_seq, "evaluate", false, "invalid frameId", NULL, 0u);
            return;
        }
        dap_nat_activate_snap(d, snap);
        fi = (size_t)local_idx;
    } else {
        DapNatThreadSnap *prim = dap_nat_get_thread_snap(d, d->nat_stopped_tid);
        if (prim != NULL) { dap_nat_activate_snap(d, prim); }
    }

    NatVal val;
    if (!nat_eval_expr(&d->nat, fi, expr, &val)) {
        dap_send_response(d, req_seq, "evaluate", false, "cannot evaluate expression", NULL, 0u);
        return;
    }

    ZeusBuf val_s;
    zeus_buf_init(&val_s);
    char tbuf[64];
    tbuf[0] = '\0';
    nat_format_natval(&d->nat, &val, &val_s, tbuf, sizeof(tbuf));
    uint32_t vref = 0u;
    if (val.is_lvalue && val.type != NULL) {
        vref = dap_nat_child_ref(d, val.type, val.addr, val.in_reg, val.raw_u64);
    }

    ZeusBuf body;
    zeus_buf_init(&body);
    (void)zeus_buf_push_str(&body, "{\"result\":");
    (void)zeus_json_buf_strn(&body, val_s.data != NULL ? (const char *)val_s.data : "", val_s.len);
    (void)zeus_buf_push_str(&body, ",\"type\":");
    (void)zeus_json_buf_str(&body, tbuf);
    char rbuf[64];
    (void)snprintf(rbuf, sizeof(rbuf), ",\"variablesReference\":%u}", vref);
    (void)zeus_buf_push_str(&body, rbuf);
    dap_send_response(d, req_seq, "evaluate", true, NULL, (const char *)body.data, body.len);
    zeus_buf_free(&body);
    zeus_buf_free(&val_s);
}

static void handle_nat_launch(DapServer *d, int64_t req_seq, const char *prog, const char *remote) {
    dap_nat_cleanup(d);
    if (d->ctx != NULL) { zeus_free(d->ctx); d->ctx = NULL; }

    d->native_mode = true;
    d->is_attach = false;
    if (remote != NULL && remote[0] != '\0') {
        d->remote_addr = dap_strdup(remote);
    }
    if (prog != NULL && prog[0] != '\0') {
        d->nat.has_dw = dbg_dwarf_load(&d->nat.dw, prog);
    }
    d->nat.target = dbg_target_new(d->nat.has_dw ? d->nat.dw.arch : DBG_ARCH_UNKNOWN);
    if (d->nat.target == NULL) {
        dap_send_response(d, req_seq, "launch", false, "out of memory", NULL, 0u);
        return;
    }
    dbg_target_set_quiet_stdio(d->nat.target, true);
    dbg_target_set_output_cb(d->nat.target, dap_nat_output_cb, d);

    char err[256];
    err[0] = '\0';
    bool ok = false;
    if (d->remote_addr != NULL) {
        ok = dbg_target_connect_remote(d->nat.target, d->remote_addr, err, sizeof(err));
    } else {
        ok = dbg_target_launch(d->nat.target, prog,
                               (const char *const *)d->prog_args, d->prog_arg_count,
                               err, sizeof(err));
    }
    if (!ok) {
        dap_nat_cleanup(d);
        dap_send_response(d, req_seq, "launch", false,
                          err[0] != '\0' ? err : "native launch failed", NULL, 0u);
        return;
    }

    uint64_t lb = 0u;
    if (d->nat.has_dw && dbg_target_get_load_base(d->nat.target, prog, &lb)) {
        d->nat.slide = lb - d->nat.dw.link_base;
    }
    d->launched = true;
    dap_send_response(d, req_seq, "launch", true, NULL, NULL, 0u);
}

static void handle_attach(DapServer *d, int64_t req_seq, const ZeusJsonVal *args) {
    int64_t raw_pid = zeus_json_get_i64(args, "pid", 0);
    uint64_t pid = raw_pid > 0 ? (uint64_t)raw_pid : 0u;
    if (pid == 0u) {
        const char *pid_s = zeus_json_get_str(args, "pid");
        if (pid_s != NULL && pid_s[0] != '\0') {
            pid = (uint64_t)strtoull(pid_s, NULL, 0);
        }
    }
    const char *prog = zeus_json_get_str(args, "program");
    const char *remote = zeus_json_get_str(args, "remote");
    if (pid == 0u && (remote == NULL || remote[0] == '\0')) {
        dap_send_response(d, req_seq, "attach", false, "missing 'pid' or 'remote'", NULL, 0u);
        return;
    }

    dap_nat_cleanup(d);
    if (d->ctx != NULL) { zeus_free(d->ctx); d->ctx = NULL; }
    d->launched = false;
    d->terminated = false;
    d->configured = false;
    d->native_mode = true;
    d->is_attach = true;
    free(d->program);
    d->program = (prog != NULL && prog[0] != '\0') ? dap_strdup(prog) : NULL;
    if (remote != NULL && remote[0] != '\0') {
        d->remote_addr = dap_strdup(remote);
    }
    if (d->program != NULL) {
        d->nat.has_dw = dbg_dwarf_load(&d->nat.dw, d->program);
    }
    d->nat.target = dbg_target_new(d->nat.has_dw ? d->nat.dw.arch : DBG_ARCH_UNKNOWN);
    if (d->nat.target == NULL) {
        dap_send_response(d, req_seq, "attach", false, "out of memory", NULL, 0u);
        return;
    }
    dbg_target_set_quiet_stdio(d->nat.target, true);
    dbg_target_set_output_cb(d->nat.target, dap_nat_output_cb, d);

    char err[256];
    err[0] = '\0';
    bool ok = false;
    if (d->remote_addr != NULL) {
        ok = dbg_target_connect_remote(d->nat.target, d->remote_addr, err, sizeof(err));
    } else {
        ok = dbg_target_attach(d->nat.target, pid, err, sizeof(err));
    }
    if (!ok) {
        dap_nat_cleanup(d);
        dap_send_response(d, req_seq, "attach", false,
                          err[0] != '\0' ? err : "native attach failed", NULL, 0u);
        return;
    }

    uint64_t lb = 0u;
    if (d->nat.has_dw && dbg_target_get_load_base(d->nat.target, d->program, &lb)) {
        d->nat.slide = lb - d->nat.dw.link_base;
    }
    nat_session_unwind(&d->nat);
    d->launched = true;
    dap_send_response(d, req_seq, "attach", true, NULL, NULL, 0u);
}

static void handle_nat_config_done(DapServer *d) {
    if (d->nat.target == NULL || !dbg_target_is_alive(d->nat.target)) { return; }
    if (d->is_attach || d->remote_addr != NULL) {
        DbgStopInfo st;
        memset(&st, 0, sizeof(st));
        st.kind = DBG_STOP_STEP;
        dap_nat_emit_stop(d, &st, d->is_attach ? "pause" : "entry");
        return;
    }
    if (d->stop_on_entry) {
        uint64_t main_addr = nat_session_resolve_func_entry(&d->nat, "main");
        if (main_addr != 0u) {
            bool had_bp = dbg_target_has_sw_bp(d->nat.target, main_addr);
            if (had_bp || dbg_target_set_sw_bp(d->nat.target, main_addr)) {
                DbgStopInfo st;
                bool ok = dbg_target_continue(d->nat.target, &st);
                if (!had_bp && dbg_target_is_alive(d->nat.target)) {
                    (void)dbg_target_clear_sw_bp(d->nat.target, main_addr);
                }
                if (ok) {
                    dap_nat_emit_stop(d, &st, (st.kind == DBG_STOP_BREAKPOINT && !had_bp) ? "entry" : NULL);
                    return;
                }
            }
        }
        DbgStopInfo st;
        memset(&st, 0, sizeof(st));
        st.kind = DBG_STOP_STEP;
        dap_nat_emit_stop(d, &st, "entry");
        return;
    }
    DbgStopInfo st;
    if (dap_nat_continue_loop(d, &st)) {
        dap_nat_emit_stop(d, &st, NULL);
    }
}

/* =========================================================================
 * Launch & Run Execution
 * ========================================================================= */

static void handle_launch(DapServer *d, int64_t req_seq, const ZeusJsonVal *args) {
    const char *prog = zeus_json_get_str(args, "program");
    const char *mode = zeus_json_get_str(args, "mode");
    const char *remote = zeus_json_get_str(args, "remote");
    bool has_remote = (remote != NULL && remote[0] != '\0');
    if ((prog == NULL || prog[0] == '\0') && !has_remote) {
        dap_send_response(d, req_seq, "launch", false, "missing 'program' path", NULL, 0u);
        return;
    }

    d->launched = false;
    d->terminated = false;
    d->configured = false;
    d->cur_frame_count = 0u;
    dap_clear_var_refs(d);
    free(d->program);
    d->program = (prog != NULL && prog[0] != '\0') ? dap_strdup(prog) : NULL;
    d->stop_on_entry = zeus_json_get_bool(args, "stopOnEntry", false);
    d->safec_on = zeus_json_get_bool(args, "safec", false);
    d->ubsan_on = zeus_json_get_bool(args, "ubsan", false);
    const char *std_s = zeus_json_get_str(args, "std");
    d->c23_on = (std_s != NULL && (strcmp(std_s, "c23") == 0 || strcmp(std_s, "c2x") == 0));
    int64_t slim = zeus_json_get_i64(args, "stepLimit", 0);
    d->step_limit = slim > 0 ? (uint64_t)slim : 0u;

    for (size_t i = 0u; i < d->prog_arg_count; i++) { free(d->prog_args[i]); }
    free(d->prog_args);
    d->prog_args = NULL;
    d->prog_arg_count = 0u;
    const ZeusJsonVal *pargs = zeus_json_obj_get(args, "args");
    if (pargs != NULL && pargs->kind == ZEUS_JSON_ARRAY && pargs->arr.count > 0u) {
        size_t an = pargs->arr.count;
        d->prog_args = (char **)calloc(an, sizeof(char *));
        if (d->prog_args != NULL) {
            for (const ZeusJsonElem *el = pargs->arr.head; el != NULL; el = el->next) {
                const ZeusJsonVal *v = el->val;
                if (v != NULL && v->kind == ZEUS_JSON_STR) {
                    d->prog_args[d->prog_arg_count++] = dap_strdup(v->str.ptr);
                }
            }
        }
    }

    bool want_native = has_remote ||
                       (mode != NULL && strcmp(mode, "native") == 0) ||
                       ((mode == NULL || strcmp(mode, "vm") != 0) &&
                        prog != NULL && zeus_debug_is_native_binary(prog));
    if (want_native) {
        handle_nat_launch(d, req_seq, prog, remote);
        return;
    }

    dap_nat_cleanup(d);
    if (d->ctx != NULL) { zeus_free(d->ctx); d->ctx = NULL; }
    d->ctx = zeus_new();
    if (d->ctx == NULL) {
        dap_send_response(d, req_seq, "launch", false, "out of memory", NULL, 0u);
        return;
    }
    zeus_set_opt_level(d->ctx, ZEUS_OPT_O0);
    zeus_set_debug_info(d->ctx, true);
    if (d->c23_on) { zeus_set_std(d->ctx, ZEUS_STD_C23); }
    if (d->safec_on) { zeus_set_safe_c(d->ctx, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_RUNTIME); }
    if (d->ubsan_on) { zeus_set_ubsan(d->ctx, ZEUS_UBSAN_ALL); }
    if (d->step_limit > 0u) { zeus_interp_set_step_limit(d->ctx, d->step_limit); }
    dap_add_default_sys_includes(d->ctx);

    const ZeusJsonVal *incs = zeus_json_obj_get(args, "includePaths");
    if (incs != NULL && incs->kind == ZEUS_JSON_ARRAY) {
        for (const ZeusJsonElem *el = incs->arr.head; el != NULL; el = el->next) {
            const ZeusJsonVal *iv = el->val;
            if (iv != NULL && iv->kind == ZEUS_JSON_STR) {
                (void)zeus_add_include_path(d->ctx, iv->str.ptr);
            }
        }
    }

    ZeusStatus st = zeus_add_file(d->ctx, d->program);
    if (st == ZEUS_OK) { st = zeus_interp_finalize(d->ctx); }
    if (st != ZEUS_OK) {
        size_t need = zeus_format_diags(d->ctx, NULL, 0u);
        char *dbuf = (char *)malloc(need + 1u);
        if (dbuf != NULL) {
            (void)zeus_format_diags(d->ctx, dbuf, need + 1u);
            dap_send_response(d, req_seq, "launch", false, dbuf, NULL, 0u);
            free(dbuf);
        } else {
            dap_send_response(d, req_seq, "launch", false, "compilation failed", NULL, 0u);
        }
        return;
    }

    d->ctx->interp.stdout_capture = &d->stdout_cap;
    d->launched = true;
    dap_send_response(d, req_seq, "launch", true, NULL, NULL, 0u);
}

static void dap_run_program(DapServer *d) {
    if (d->ctx == NULL || !d->ctx->has_interp) { return; }

    d->ctx->interp.debug_active = true;
    d->ctx->interp.debug_hook = dap_debug_hook;
    d->ctx->interp.debug_ud = d;
    d->step_mode = d->stop_on_entry ? DAP_STEP_ENTRY : DAP_STEP_RUN;

    ZeusStatus st = zeus_interp_run_constructors(d->ctx);
    int exit_code = 0;
    if (st == ZEUS_OK && !d->disconnected) {
        size_t argc = 1u + d->prog_arg_count;
        char **argv = (char **)calloc(argc + 1u, sizeof(char *));
        if (argv != NULL) {
            argv[0] = d->program;
            for (size_t i = 0u; i < d->prog_arg_count; i++) {
                argv[i + 1u] = d->prog_args[i];
            }
            /* Register argv array & each string as read-only host regions for Safe C / FFI */
            (void)zeus_interp_allow_host_region(d->ctx, argv, (argc + 1u) * sizeof(char *), false);
            for (size_t i = 0u; i < argc; i++) {
                if (argv[i] != NULL) {
                    (void)zeus_interp_allow_host_region(d->ctx, argv[i], strlen(argv[i]) + 1u, false);
                }
            }
            ZeusVal margs[2] = { zeus_val_i64((int64_t)argc), zeus_val_ptr(argv) };
            ZeusVal mret = zeus_val_void();
            st = zeus_interp_call(d->ctx, "main", margs, 2u, &mret);
            exit_code = (st == ZEUS_OK) ? (int)mret.i64 : 1;
            for (size_t i = 0u; i < argc; i++) {
                if (argv[i] != NULL) {
                    (void)zeus_interp_revoke_host_region(d->ctx, argv[i]);
                }
            }
            (void)zeus_interp_revoke_host_region(d->ctx, argv);
            free(argv);
        }
    } else if (st != ZEUS_OK) {
        exit_code = 1;
    }
    if (st == ZEUS_OK && !d->disconnected) {
        d->ctx->interp.debug_active = false;
        (void)zeus_interp_run_destructors(d->ctx);
    }
    d->ctx->interp.debug_active = false;
    dap_flush_stdout(d);

    if (!d->disconnected) {
        char ebuf[64];
        int n = snprintf(ebuf, sizeof(ebuf), "{\"exitCode\":%d}", exit_code);
        dap_send_event(d, "exited", ebuf, n > 0 ? (size_t)n : 0u);
        dap_send_event(d, "terminated", "{}", 2u);
        d->terminated = true;
    }
}

static void dap_server_free(DapServer *d) {
    dap_nat_cleanup(d);
    free(d->program);
    for (size_t i = 0u; i < d->prog_arg_count; i++) { free(d->prog_args[i]); }
    free(d->prog_args);
    for (size_t i = 0u; i < d->bp_count; i++) { free(d->bps[i].file); }
    free(d->bps);
    free(d->var_refs);
    zeus_buf_free(&d->stdout_cap);
    if (d->ctx != NULL) { zeus_free(d->ctx); }
}

int zeus_dap_main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            fprintf(stdout,
                    "Usage: zeus dap\n"
                    "Cross-platform Bytecode VM & Native OS Debug Adapter (DAP over stdio)\n");
            return 0;
        }
    }

    zeus_jsonrpc_init_stdio();

    DapServer srv;
    memset(&srv, 0, sizeof(srv));
    zeus_buf_init(&srv.stdout_cap);

    ZeusBuf body;
    zeus_buf_init(&body);
    ZeusArena msg_arena;
    zeus_arena_init(&msg_arena, 16u * 1024u);

    while (!srv.disconnected && zeus_jsonrpc_read_message(stdin, &body)) {
        zeus_arena_reset(&msg_arena);
        ZeusJsonVal *msg = NULL;
        if (!zeus_json_parse(&msg_arena, (const char *)body.data, body.len, &msg) ||
            msg == NULL || msg->kind != ZEUS_JSON_OBJECT) {
            continue;
        }
        const char *cmd = zeus_json_get_str(msg, "command");
        int64_t rseq = zeus_json_get_i64(msg, "seq", 0);
        const ZeusJsonVal *args = zeus_json_obj_get(msg, "arguments");
        if (cmd == NULL) { continue; }

        if (strcmp(cmd, "initialize") == 0) {
            srv.initialized = true;
            static const char k_caps[] =
                "{\"supportsConfigurationDoneRequest\":true,"
                "\"supportsConditionalBreakpoints\":true,"
                "\"supportsEvaluateForHovers\":true,"
                "\"supportsTerminateRequest\":true,"
                "\"supportsStepBack\":false}";
            dap_send_response(&srv, rseq, cmd, true, NULL, k_caps, sizeof(k_caps) - 1u);
            dap_send_event(&srv, "initialized", NULL, 0u);
        } else if (strcmp(cmd, "launch") == 0) {
            handle_launch(&srv, rseq, args);
        } else if (strcmp(cmd, "attach") == 0) {
            handle_attach(&srv, rseq, args);
        } else if (strcmp(cmd, "setBreakpoints") == 0) {
            if (srv.native_mode) { handle_nat_set_breakpoints(&srv, rseq, args); }
            else { handle_set_breakpoints(&srv, rseq, args); }
        } else if (strcmp(cmd, "configurationDone") == 0) {
            if (srv.configured) {
                dap_send_response(&srv, rseq, cmd, false, "already configured", NULL, 0u);
                continue;
            }
            srv.configured = true;
            dap_send_response(&srv, rseq, cmd, true, NULL, NULL, 0u);
            if (srv.launched && !srv.terminated) {
                if (srv.native_mode) { handle_nat_config_done(&srv); }
                else { dap_run_program(&srv); }
            }
        } else if (strcmp(cmd, "threads") == 0) {
            if (srv.native_mode) { handle_nat_threads(&srv, rseq); }
            else {
                static const char k_th[] = "{\"threads\":[{\"id\":1,\"name\":\"main\"}]}";
                dap_send_response(&srv, rseq, cmd, true, NULL, k_th, sizeof(k_th) - 1u);
            }
        } else if (srv.native_mode && strcmp(cmd, "stackTrace") == 0) {
            handle_nat_stack_trace(&srv, rseq, args);
        } else if (srv.native_mode && strcmp(cmd, "scopes") == 0) {
            handle_nat_scopes(&srv, rseq, args);
        } else if (srv.native_mode && strcmp(cmd, "variables") == 0) {
            handle_nat_variables(&srv, rseq, args);
        } else if (srv.native_mode && strcmp(cmd, "evaluate") == 0) {
            handle_nat_evaluate(&srv, rseq, args);
        } else if (srv.native_mode && strcmp(cmd, "continue") == 0) {
            static const char k_cont[] = "{\"allThreadsContinued\":true}";
            dap_send_response(&srv, rseq, cmd, true, NULL, k_cont, sizeof(k_cont) - 1u);
            if (srv.nat.target != NULL && dbg_target_is_alive(srv.nat.target)) {
                int64_t ctid = zeus_json_get_i64(args, "threadId", 0);
                if (ctid > 0) { (void)dbg_target_select_thread(srv.nat.target, (uint64_t)ctid); }
                DbgStopInfo st;
                if (dap_nat_continue_loop(&srv, &st)) {
                    dap_nat_emit_stop(&srv, &st, NULL);
                }
            }
        } else if (srv.native_mode && (strcmp(cmd, "next") == 0 || strcmp(cmd, "stepIn") == 0)) {
            bool step_over = (strcmp(cmd, "next") == 0);
            dap_send_response(&srv, rseq, cmd, true, NULL, NULL, 0u);
            if (srv.nat.target != NULL && dbg_target_is_alive(srv.nat.target)) {
                int64_t stid = zeus_json_get_i64(args, "threadId", 0);
                if (stid > 0) {
                    (void)dbg_target_select_thread(srv.nat.target, (uint64_t)stid);
                    nat_session_unwind(&srv.nat);
                }
                DbgStopInfo st;
                if (nat_step_source(&srv.nat, step_over, &st)) {
                    dap_nat_emit_stop(&srv, &st, NULL);
                }
            }
        } else if (srv.native_mode && strcmp(cmd, "stepOut") == 0) {
            dap_send_response(&srv, rseq, cmd, true, NULL, NULL, 0u);
            if (srv.nat.target != NULL && dbg_target_is_alive(srv.nat.target)) {
                int64_t stid = zeus_json_get_i64(args, "threadId", 0);
                if (stid > 0) {
                    (void)dbg_target_select_thread(srv.nat.target, (uint64_t)stid);
                    nat_session_unwind(&srv.nat);
                }
                DbgStopInfo st;
                if (nat_step_out(&srv.nat, &st)) {
                    dap_nat_emit_stop(&srv, &st, st.kind == DBG_STOP_BREAKPOINT ? "step" : NULL);
                }
            }
        } else if (strcmp(cmd, "disconnect") == 0 || strcmp(cmd, "terminate") == 0) {
            if (srv.native_mode && srv.nat.target != NULL && dbg_target_is_alive(srv.nat.target)) {
                if (strcmp(cmd, "disconnect") == 0 && srv.is_attach) {
                    dbg_target_detach(srv.nat.target);
                } else {
                    dbg_target_kill(srv.nat.target);
                }
            }
            srv.disconnected = true;
            dap_send_response(&srv, rseq, cmd, true, NULL, NULL, 0u);
        } else {
            dap_send_response(&srv, rseq, cmd, true, NULL, NULL, 0u);
        }
    }

    zeus_arena_free(&msg_arena);
    zeus_buf_free(&body);
    dap_server_free(&srv);
    return 0;
}
