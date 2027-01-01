#include "dap/debug_cli.h"
#include "dap/debug_native.h"

#include "api/zeus_internal.h"
#include "core/buf.h"
#include "core/diag.h"
#include "core/zeus_core.h"
#include "frontend/ast.h"
#include "interp/interp.h"
#include "repl/repl_internal.h"
#include "zeus.h"

#include <ctype.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * Data Structures
 * ========================================================================= */

typedef enum DbgStepMode {
    DBG_STEP_RUN = 0,
    DBG_STEP_ENTRY,
    DBG_STEP_IN,
    DBG_STEP_OVER,
    DBG_STEP_OUT
} DbgStepMode;

typedef struct DbgBreakpoint {
    uint32_t id;
    char *file;      /* NULL if any file */
    char *func_name; /* Non-NULL if function breakpoint */
    uint32_t line;   /* Resolved line number */
    char *cond;      /* Optional C condition expression */
    uint32_t hits;
    bool enabled;
} DbgBreakpoint;

typedef struct DbgWatchpoint {
    uint32_t id;
    char *expr;
    char *last_val;
    bool has_val;
    bool enabled;
} DbgWatchpoint;

typedef struct DbgSrcFile {
    char *path;
    char *text;
    size_t len;
    uint32_t *line_offs; /* Byte offset of line (i+1), 0-indexed */
    uint32_t line_count;
} DbgSrcFile;

typedef struct DbgCli {
    ZeusContext *ctx;
    ZeusBuf stdout_cap;

    bool safec_on;
    bool c23_on;
    bool ubsan_on;
    bool quit_requested;
    bool terminated;

    DbgStepMode step_mode;
    uint32_t step_target_depth;
    uint32_t selected_frame; /* 0 = innermost (top), frame_count-1 = outermost */
    char last_cmd[128];

    DbgBreakpoint *bps;
    size_t bp_count;
    size_t bp_cap;
    uint32_t next_bp_id;

    DbgWatchpoint *wps;
    size_t wp_count;
    size_t wp_cap;
    uint32_t next_wp_id;

    DbgSrcFile *src_files;
    size_t src_file_count;
    size_t src_file_cap;

    const char *primary_file;
    char **init_cmds;
    size_t init_cmd_count;
    size_t init_cmd_idx;
} DbgCli;

/* =========================================================================
 * Utilities & Source Cache
 * ========================================================================= */

static char *dbg_strdup(const char *s) {
    if (s == NULL) { return NULL; }
    size_t n = strlen(s);
    char *p = (char *)malloc(n + 1u);
    if (p != NULL) { memcpy(p, s, n + 1u); }
    return p;
}

static const char *dbg_basename(const char *path) {
    if (path == NULL) { return ""; }
    const char *s1 = strrchr(path, '/');
    const char *s2 = strrchr(path, '\\');
    const char *s = (s1 != NULL && (s2 == NULL || s1 > s2)) ? s1 : s2;
    return s != NULL ? s + 1 : path;
}

static bool dbg_paths_match(const char *a, const char *b) {
    if (a == NULL || b == NULL) { return false; }
    if (strcmp(a, b) == 0) { return true; }
    return strcmp(dbg_basename(a), dbg_basename(b)) == 0;
}

#if defined(__APPLE__) || defined(_WIN32)
static bool dbg_file_exists(const char *path) {
    if (path == NULL || path[0] == '\0') { return false; }
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) { return false; }
    fclose(fp);
    return true;
}
#endif

static void dbg_add_default_sys_includes(ZeusContext *ctx) {
#if defined(ZEUS_BUILTIN_INCLUDE_DIR)
    (void)zeus_add_system_include_path(ctx, ZEUS_BUILTIN_INCLUDE_DIR);
#endif
#if defined(__APPLE__)
    const char *env_sdk = getenv("SDKROOT");
    const char *cands[4] = {
        env_sdk,
        "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk",
        "/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk",
        ""
    };
    for (size_t i = 0u; i < 4u; i++) {
        if (cands[i] == NULL) { continue; }
        char inc[1024], probe[1088];
        if (cands[i][0] == '\0') {
            (void)snprintf(inc, sizeof(inc), "/usr/include");
        } else {
            (void)snprintf(inc, sizeof(inc), "%s/usr/include", cands[i]);
        }
        (void)snprintf(probe, sizeof(probe), "%s/stdio.h", inc);
        if (dbg_file_exists(probe)) {
            (void)zeus_add_system_include_path(ctx, inc);
            return;
        }
    }
#elif defined(_WIN32)
    const char *win_cands[2] = {
        "C:/llvm-mingw/include",
        "C:/llvm-mingw/aarch64-w64-mingw32/include"
    };
    for (size_t i = 0u; i < 2u; i++) {
        char probe[1024];
        (void)snprintf(probe, sizeof(probe), "%s/stdio.h", win_cands[i]);
        if (dbg_file_exists(probe)) {
            (void)zeus_add_system_include_path(ctx, win_cands[i]);
        }
    }
#else
#if defined(__aarch64__)
    (void)zeus_add_system_include_path(ctx, "/usr/include/aarch64-linux-gnu");
#elif defined(__riscv)
    (void)zeus_add_system_include_path(ctx, "/usr/include/riscv64-linux-gnu");
#else
    (void)zeus_add_system_include_path(ctx, "/usr/include/x86_64-linux-gnu");
#endif
    (void)zeus_add_system_include_path(ctx, "/usr/local/include");
    (void)zeus_add_system_include_path(ctx, "/usr/include");
#endif
}

static const DbgSrcFile *dbg_load_source(DbgCli *d, const char *path) {
    if (path == NULL || path[0] == '\0') { return NULL; }
    for (size_t i = 0u; i < d->src_file_count; i++) {
        if (strcmp(d->src_files[i].path, path) == 0) {
            return &d->src_files[i];
        }
    }
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) { return NULL; }
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return NULL; }
    long sz = ftell(fp);
    if (sz < 0 || fseek(fp, 0, SEEK_SET) != 0) { fclose(fp); return NULL; }
    size_t len = (size_t)sz;
    char *text = (char *)malloc(len + 1u);
    if (text == NULL) { fclose(fp); return NULL; }
    if (len > 0u && fread(text, 1u, len, fp) != len) {
        free(text);
        fclose(fp);
        return NULL;
    }
    text[len] = '\0';
    fclose(fp);

    uint32_t lcount = 1u;
    for (size_t i = 0u; i < len; i++) {
        if (text[i] == '\n') { lcount++; }
    }
    uint32_t *loffs = (uint32_t *)malloc((size_t)(lcount + 1u) * sizeof(uint32_t));
    if (loffs == NULL) { free(text); return NULL; }
    uint32_t li = 0u;
    loffs[li++] = 0u;
    for (size_t i = 0u; i < len; i++) {
        if (text[i] == '\n' && li < lcount) {
            loffs[li++] = (uint32_t)(i + 1u);
        }
    }
    loffs[li] = (uint32_t)len;

    if (d->src_file_count == d->src_file_cap) {
        size_t ncap = d->src_file_cap != 0u ? d->src_file_cap * 2u : 8u;
        DbgSrcFile *nf = (DbgSrcFile *)zeus_realloc_array(d->src_files, ncap, sizeof(DbgSrcFile));
        if (nf == NULL) { free(loffs); free(text); return NULL; }
        d->src_files = nf;
        d->src_file_cap = ncap;
    }
    DbgSrcFile *sf = &d->src_files[d->src_file_count++];
    sf->path = dbg_strdup(path);
    sf->text = text;
    sf->len = len;
    sf->line_offs = loffs;
    sf->line_count = li;
    return sf;
}

static void dbg_flush_program_stdout(DbgCli *d) {
    if (d->stdout_cap.len > 0u) {
        (void)fwrite(d->stdout_cap.data, 1u, d->stdout_cap.len, stdout);
        if (d->stdout_cap.data[d->stdout_cap.len - 1u] != '\n') {
            fputc('\n', stdout);
        }
        fflush(stdout);
        d->stdout_cap.len = 0u;
    }
}

static bool dbg_line_has_bp(const DbgCli *d, const char *file, uint32_t line) {
    for (size_t i = 0u; i < d->bp_count; i++) {
        if (!d->bps[i].enabled || d->bps[i].line != line) { continue; }
        if (d->bps[i].file == NULL || file == NULL || dbg_paths_match(d->bps[i].file, file)) {
            return true;
        }
    }
    return false;
}

static void dbg_print_source_lines(DbgCli *d, const char *file, uint32_t center_line,
                                   uint32_t active_line, uint32_t radius) {
    const DbgSrcFile *sf = dbg_load_source(d, file);
    if (sf == NULL || sf->line_count == 0u) {
        printf("  (source unavailable for %s)\n", file != NULL ? file : "<unknown>");
        return;
    }
    uint32_t lo = (center_line > radius) ? (center_line - radius) : 1u;
    uint32_t hi = center_line + radius;
    if (hi > sf->line_count) { hi = sf->line_count; }
    for (uint32_t ln = lo; ln <= hi; ln++) {
        uint32_t s = sf->line_offs[ln - 1u];
        uint32_t e = sf->line_offs[ln];
        while (e > s && (sf->text[e - 1u] == '\n' || sf->text[e - 1u] == '\r')) { e--; }
        const char *mark = (ln == active_line) ? "=>" : "  ";
        char bpm = dbg_line_has_bp(d, file, ln) ? '*' : ' ';
        printf("%s%c%4u | %.*s\n", mark, bpm, ln, (int)(e - s), sf->text + s);
    }
}

/* =========================================================================
 * Variable Inspection & Sandboxed C Expression Evaluator
 * ========================================================================= */

static bool dbg_get_local_addr(const ZeusInterpModule *im, const ZeusInterpDebugFrame *fr,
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

static bool dbg_eval_path_fast(DbgCli *d, const ZeusInterpDebugFrame *fr,
                               const char *expr, const ZeusType **out_ty,
                               const uint8_t **out_addr, size_t *out_sz) {
    const char *p = expr;
    while (*p != '\0' && isspace((unsigned char)*p)) { p++; }

    bool deref_lead = false;
    bool addr_of_lead = false;
    if (*p == '*') {
        deref_lead = true;
        p++;
        while (*p != '\0' && isspace((unsigned char)*p)) { p++; }
    } else if (*p == '&') {
        addr_of_lead = true;
        p++;
        while (*p != '\0' && isspace((unsigned char)*p)) { p++; }
    }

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

    if (fr != NULL && fr->func_idx < im->func_count) {
        const ZeusInterpFunc *fn = &im->funcs[fr->func_idx];
        for (uint32_t i = 0u; i < fn->dbg_var_count; i++) {
            if (fn->dbg_vars[i].name != NULL && strcmp(fn->dbg_vars[i].name, id) == 0) {
                if (dbg_get_local_addr(im, fr, &fn->dbg_vars[i], &cur_addr, &cur_sz)) {
                    cur_ty = fn->dbg_vars[i].c_type;
                    break;
                }
            }
        }
    }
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

    for (;;) {
        while (*p != '\0' && isspace((unsigned char)*p)) { p++; }
        if (*p == '\0') { break; }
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
            if (found == NULL || found->type == NULL) { return false; }
            size_t fsz = (size_t)(found->type->size > 0u ? found->type->size : 1u);
            if (found->offset + fsz > cur_sz) { return false; }
            cur_ty = found->type;
            cur_addr = cur_addr + found->offset;
            cur_sz = fsz;
        } else if (*p == '[') {
            p++;
            while (*p != '\0' && isspace((unsigned char)*p)) { p++; }
            char *endp = NULL;
            long long idx = strtoll(p, &endp, 0);
            if (endp == p) { return false; }
            p = endp;
            while (*p != '\0' && isspace((unsigned char)*p)) { p++; }
            if (*p != ']') { return false; }
            p++;
            if (cur_ty->kind == TY_ARRAY && cur_ty->base != NULL) {
                size_t esz = (size_t)(cur_ty->base->size > 0u ? cur_ty->base->size : 1u);
                if (idx < 0 || ((uint64_t)idx + 1u) * esz > cur_sz) { return false; }
                cur_ty = cur_ty->base;
                cur_addr = cur_addr + (size_t)idx * esz;
                cur_sz = esz;
            } else if (cur_ty->kind == TY_PTR && cur_ty->base != NULL && cur_sz >= sizeof(void *)) {
                void *ptr_v = NULL;
                memcpy(&ptr_v, cur_addr, sizeof(ptr_v));
                size_t esz = (size_t)(cur_ty->base->size > 0u ? cur_ty->base->size : 1u);
                if (ptr_v == NULL || idx < 0) { return false; }
                const uint8_t *elem = (const uint8_t *)ptr_v + (size_t)idx * esz;
                if (!zeus_interp_ptr_valid(d->ctx, elem, esz, false)) { return false; }
                cur_ty = cur_ty->base;
                cur_addr = elem;
                cur_sz = esz;
            } else {
                return false;
            }
        } else {
            return false;
        }
    }

    if (addr_of_lead) {
        return false; /* Let general evaluator handle &expr cleanly */
    }
    if (deref_lead) {
        if (cur_ty->kind != TY_PTR || cur_ty->base == NULL || cur_sz < sizeof(void *)) {
            return false;
        }
        void *ptr_v = NULL;
        memcpy(&ptr_v, cur_addr, sizeof(ptr_v));
        size_t bsz = (size_t)(cur_ty->base->size > 0u ? cur_ty->base->size : 1u);
        if (ptr_v == NULL || !zeus_interp_ptr_valid(d->ctx, ptr_v, bsz, false)) {
            return false;
        }
        cur_ty = cur_ty->base;
        cur_addr = (const uint8_t *)ptr_v;
        cur_sz = bsz;
    }

    *out_ty = cur_ty;
    *out_addr = cur_addr;
    *out_sz = cur_sz;
    return true;
}

static bool dbg_type_contains_record(const ZeusType *ty, uint32_t depth) {
    if (ty == NULL || depth > 8u) { return false; }
    if (ty->kind == TY_STRUCT || ty->kind == TY_UNION || ty->kind == TY_ENUM) { return true; }
    if (ty->kind == TY_PTR || ty->kind == TY_ARRAY) {
        return dbg_type_contains_record(ty->base, depth + 1u);
    }
    return false;
}

static bool dbg_expr_is_safe_c(const char *expr) {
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
        if (c == '#' || c == ';' || c == '{' || c == '}') { return false; }
        if (c == '(') { paren++; }
        else if (c == ')') {
            if (paren == 0) { return false; }
            paren--;
        }
    }
    return !in_str && !in_chr && paren == 0;
}

static bool dbg_eval_general_c(DbgCli *d, const ZeusInterpDebugFrame *fr,
                               const char *expr, int64_t *out_i64, ZeusBuf *out_val,
                               ZeusBuf *out_type) {
    if (!dbg_expr_is_safe_c(expr)) { return false; }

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
    for (uint32_t i = 0u; i < im->global_count; i++) {
        const ZeusInterpGlobalDesc *g = &im->globals[i];
        if (g->name == NULL || g->addr == NULL || g->c_type == NULL) { continue; }
        if (strncmp(g->name, "__zeus_", 7u) == 0 || g->name[0] == '.') { continue; }
        if (dbg_type_contains_record(g->c_type, 0u)) { continue; }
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

    if (fr != NULL && fr->func_idx < im->func_count) {
        const ZeusInterpFunc *fn = &im->funcs[fr->func_idx];
        for (uint32_t i = 0u; i < fn->dbg_var_count; i++) {
            const ZeusInterpDbgVar *dv = &fn->dbg_vars[i];
            if (dv->name == NULL || dv->c_type == NULL) { continue; }
            if (dbg_type_contains_record(dv->c_type, 0u)) { continue; }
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
            if (!dbg_get_local_addr(im, fr, dv, &addr, &sz)) { continue; }
            (void)zeus_buf_push_str(&src, "extern ");
            zeus_repl_format_type_decl(&src, dv->c_type, dv->name, false, false);
            (void)zeus_buf_push_str(&src, ";\n");
            (void)zeus_add_symbol(ectx, dv->name, (void *)(uintptr_t)addr);
            (void)zeus_interp_allow_host_region(ectx, addr, sz, false);
        }
    }

    (void)zeus_buf_push_str(&src, "int64_t __zeus_dbg_eval(void) { return (int64_t)(");
    (void)zeus_buf_push_str(&src, expr);
    (void)zeus_buf_push_str(&src, "); }\n");

    bool ok = false;
    if (zeus_add_string(ectx, "<dbg-eval>", (const char *)src.data, src.len) == ZEUS_OK &&
        zeus_interp_finalize(ectx) == ZEUS_OK) {
        ectx->interp.stdout_capture = &eval_stdout;
        ZeusVal rv = zeus_val_void();
        if (zeus_interp_call(ectx, "__zeus_dbg_eval", NULL, 0u, &rv) == ZEUS_OK) {
            if (out_i64 != NULL) { *out_i64 = rv.i64; }
            if (out_val != NULL) {
                char nbuf[64];
                (void)snprintf(nbuf, sizeof(nbuf), "%lld", (long long)rv.i64);
                (void)zeus_buf_push_str(out_val, nbuf);
            }
            if (out_type != NULL) {
                (void)zeus_buf_push_str(out_type, "int64_t");
            }
            ok = true;
        }
    }
    zeus_buf_free(&eval_stdout);
    zeus_buf_free(&src);
    zeus_free(ectx);
    return ok;
}

static bool dbg_eval_expr_text(DbgCli *d, const ZeusInterpDebugFrame *fr, const char *expr,
                               ZeusBuf *out_val, ZeusBuf *out_type) {
    const ZeusType *ty = NULL;
    const uint8_t *addr = NULL;
    size_t sz = 0u;
    if (dbg_eval_path_fast(d, fr, expr, &ty, &addr, &sz)) {
        if (out_val != NULL) {
            zeus_repl_pretty_value(NULL, d->ctx, ty, addr, sz, false, true, out_val);
        }
        if (out_type != NULL) {
            zeus_repl_format_type_name(out_type, ty);
        }
        return true;
    }
    return dbg_eval_general_c(d, fr, expr, NULL, out_val, out_type);
}

/* =========================================================================
 * Breakpoints & Watchpoints
 * ========================================================================= */

static uint32_t dbg_resolve_line(const DbgCli *d, const char *file, uint32_t req_line,
                                 bool *out_ok) {
    *out_ok = false;
    if (d->ctx == NULL || !d->ctx->has_interp) { return req_line; }
    const ZeusInterpModule *im = &d->ctx->interp;
    uint32_t best = 0u;
    for (uint32_t fi = 0u; fi < im->func_count; fi++) {
        const ZeusInterpFunc *fn = &im->funcs[fi];
        if (!fn->is_defined || fn->code_lines == NULL) { continue; }
        if (file != NULL && fn->src_file != NULL && !dbg_paths_match(fn->src_file, file)) {
            continue;
        }
        for (uint32_t pc = 0u; pc < fn->code_count; pc++) {
            uint32_t ln = fn->code_lines[pc];
            if (ln == 0u) { continue; }
            if (ln == req_line) {
                *out_ok = true;
                return ln;
            }
            if (ln > req_line && (best == 0u || ln < best)) {
                best = ln;
            }
        }
    }
    if (best != 0u) {
        *out_ok = true;
        return best;
    }
    return req_line;
}

static bool dbg_resolve_func(const DbgCli *d, const char *func_name,
                             const char **out_file, uint32_t *out_line) {
    if (d->ctx == NULL || !d->ctx->has_interp || func_name == NULL) { return false; }
    const ZeusInterpModule *im = &d->ctx->interp;
    for (uint32_t fi = 0u; fi < im->func_count; fi++) {
        const ZeusInterpFunc *fn = &im->funcs[fi];
        if (!fn->is_defined || fn->name == NULL) { continue; }
        if (strcmp(fn->name, func_name) != 0) { continue; }
        uint32_t first_ln = 0u;
        if (fn->code_lines != NULL) {
            for (uint32_t pc = 0u; pc < fn->code_count; pc++) {
                if (fn->code_lines[pc] > 0u) {
                    first_ln = fn->code_lines[pc];
                    break;
                }
            }
        }
        if (first_ln == 0u) { first_ln = fn->src_line; }
        *out_file = fn->src_file;
        *out_line = first_ln;
        return first_ln > 0u;
    }
    return false;
}

static bool dbg_add_breakpoint(DbgCli *d, const char *spec, const char *cur_file) {
    const char *p = spec;
    while (*p != '\0' && isspace((unsigned char)*p)) { p++; }
    if (*p == '\0') {
        printf("Usage: b <line> | b <file>:<line> | b <func> [if <cond>]\n");
        return false;
    }

    /* Split optional ` if <cond>` */
    const char *if_pos = strstr(p, " if ");
    size_t loc_len = (if_pos != NULL) ? (size_t)(if_pos - p) : strlen(p);
    while (loc_len > 0u && isspace((unsigned char)p[loc_len - 1u])) { loc_len--; }
    const char *cond = (if_pos != NULL) ? (if_pos + 4) : NULL;
    if (cond != NULL) {
        while (*cond != '\0' && isspace((unsigned char)*cond)) { cond++; }
        if (*cond == '\0') { cond = NULL; }
    }

    char loc_buf[512];
    if (loc_len >= sizeof(loc_buf)) { loc_len = sizeof(loc_buf) - 1u; }
    memcpy(loc_buf, p, loc_len);
    loc_buf[loc_len] = '\0';

    const char *bp_file = cur_file != NULL ? cur_file : d->primary_file;
    const char *bp_func = NULL;
    uint32_t bp_line = 0u;
    bool resolved = false;

    char *colon = strrchr(loc_buf, ':');
    if (colon != NULL && isdigit((unsigned char)colon[1])) {
        *colon = '\0';
        bp_file = loc_buf;
        uint32_t req = (uint32_t)strtoul(colon + 1, NULL, 10);
        bp_line = dbg_resolve_line(d, bp_file, req, &resolved);
    } else if (isdigit((unsigned char)loc_buf[0])) {
        uint32_t req = (uint32_t)strtoul(loc_buf, NULL, 10);
        bp_line = dbg_resolve_line(d, bp_file, req, &resolved);
    } else {
        const char *ff = NULL;
        uint32_t fl = 0u;
        if (dbg_resolve_func(d, loc_buf, &ff, &fl)) {
            bp_file = ff;
            bp_func = loc_buf;
            bp_line = fl;
            resolved = true;
        } else {
            printf("Function '%s' not found.\n", loc_buf);
            return false;
        }
    }

    if (!resolved || bp_line == 0u) {
        printf("No executable line found for '%s'.\n", loc_buf);
        return false;
    }

    if (d->bp_count == d->bp_cap) {
        size_t ncap = d->bp_cap != 0u ? d->bp_cap * 2u : 16u;
        DbgBreakpoint *nb = (DbgBreakpoint *)zeus_realloc_array(d->bps, ncap, sizeof(DbgBreakpoint));
        if (nb == NULL) { return false; }
        d->bps = nb;
        d->bp_cap = ncap;
    }
    DbgBreakpoint *bp = &d->bps[d->bp_count++];
    memset(bp, 0, sizeof(*bp));
    bp->id = ++d->next_bp_id;
    bp->file = bp_file != NULL ? dbg_strdup(bp_file) : NULL;
    bp->func_name = bp_func != NULL ? dbg_strdup(bp_func) : NULL;
    bp->line = bp_line;
    bp->cond = cond != NULL ? dbg_strdup(cond) : NULL;
    bp->enabled = true;

    printf("Breakpoint %u set at %s:%u", bp->id,
           bp->file != NULL ? dbg_basename(bp->file) : "<any>", bp->line);
    if (bp->func_name != NULL) { printf(" (%s)", bp->func_name); }
    if (bp->cond != NULL) { printf(" if %s", bp->cond); }
    printf("\n");
    return true;
}

static DbgBreakpoint *dbg_match_breakpoint(DbgCli *d, const ZeusInterpDebugFrame *top) {
    for (size_t i = 0u; i < d->bp_count; i++) {
        DbgBreakpoint *bp = &d->bps[i];
        if (!bp->enabled || bp->line != top->line) { continue; }
        if (bp->file != NULL && top->src_file != NULL && !dbg_paths_match(bp->file, top->src_file)) {
            continue;
        }
        if (bp->cond != NULL) {
            int64_t cv = 0;
            if (!dbg_eval_general_c(d, top, bp->cond, &cv, NULL, NULL) || cv == 0) {
                continue;
            }
        }
        bp->hits++;
        return bp;
    }
    return NULL;
}

static DbgWatchpoint *dbg_check_watchpoints(DbgCli *d, const ZeusInterpDebugFrame *top,
                                            char **out_old, char **out_new) {
    for (size_t i = 0u; i < d->wp_count; i++) {
        DbgWatchpoint *wp = &d->wps[i];
        if (!wp->enabled || wp->expr == NULL) { continue; }
        ZeusBuf val;
        zeus_buf_init(&val);
        bool ok = dbg_eval_expr_text(d, top, wp->expr, &val, NULL);
        if (!ok) {
            zeus_buf_free(&val);
            continue;
        }
        (void)zeus_buf_push_u8(&val, 0u);
        const char *cur = (val.data != NULL) ? (const char *)val.data : "";
        if (!wp->has_val) {
            wp->last_val = dbg_strdup(cur);
            wp->has_val = true;
            zeus_buf_free(&val);
            continue;
        }
        if (wp->last_val != NULL && strcmp(wp->last_val, cur) != 0) {
            *out_old = wp->last_val;
            *out_new = dbg_strdup(cur);
            wp->last_val = dbg_strdup(cur);
            zeus_buf_free(&val);
            return wp;
        }
        zeus_buf_free(&val);
    }
    return NULL;
}

/* =========================================================================
 * Interactive Inspection Commands
 * ========================================================================= */

static void dbg_print_backtrace(const DbgCli *d, const ZeusInterpDebugFrame *frames,
                                uint32_t frame_count) {
    for (uint32_t depth = 0u; depth < frame_count; depth++) {
        uint32_t idx = frame_count - 1u - depth;
        const ZeusInterpDebugFrame *fr = &frames[idx];
        const char *mark = (depth == d->selected_frame) ? "->" : "  ";
        printf("%s #%u %s() at %s:%u\n", mark, depth,
               fr->func_name != NULL ? fr->func_name : "<anon>",
               fr->src_file != NULL ? dbg_basename(fr->src_file) : "<unknown>",
               fr->line);
    }
}

static void dbg_print_locals(DbgCli *d, const ZeusInterpDebugFrame *fr) {
    const ZeusInterpModule *im = &d->ctx->interp;
    if (fr == NULL || fr->func_idx >= im->func_count) { return; }
    const ZeusInterpFunc *fn = &im->funcs[fr->func_idx];
    uint32_t shown = 0u;
    for (uint32_t i = 0u; i < fn->dbg_var_count; i++) {
        const ZeusInterpDbgVar *dv = &fn->dbg_vars[i];
        if (dv->name == NULL || dv->c_type == NULL) { continue; }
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
        if (!dbg_get_local_addr(im, fr, dv, &addr, &sz)) { continue; }
        ZeusBuf val, ty;
        zeus_buf_init(&val);
        zeus_buf_init(&ty);
        zeus_repl_pretty_value(NULL, d->ctx, dv->c_type, addr, sz, false, true, &val);
        zeus_repl_format_type_name(&ty, dv->c_type);
        printf("  (%.*s) %s = %.*s\n",
               ty.data != NULL ? (int)ty.len : 1,
               ty.data != NULL ? (const char *)ty.data : "?",
               dv->name,
               val.data != NULL ? (int)val.len : 1,
               val.data != NULL ? (const char *)val.data : "?");
        zeus_buf_free(&val);
        zeus_buf_free(&ty);
        shown++;
    }
    if (shown == 0u) {
        printf("  (no locals in frame)\n");
    }
}

static void dbg_print_globals(DbgCli *d) {
    const ZeusInterpModule *im = &d->ctx->interp;
    uint32_t shown = 0u;
    for (uint32_t i = 0u; i < im->global_count; i++) {
        const ZeusInterpGlobalDesc *g = &im->globals[i];
        if (g->name == NULL || g->addr == NULL || g->c_type == NULL) { continue; }
        if (strncmp(g->name, "__zeus_", 7u) == 0 ||
            strncmp(g->name, "__safec_", 8u) == 0 ||
            g->name[0] == '.') {
            continue;
        }
        ZeusBuf val, ty;
        zeus_buf_init(&val);
        zeus_buf_init(&ty);
        zeus_repl_pretty_value(NULL, d->ctx, g->c_type, g->addr, g->size, false, true, &val);
        zeus_repl_format_type_name(&ty, g->c_type);
        printf("  (%.*s) %s = %.*s\n",
               ty.data != NULL ? (int)ty.len : 1,
               ty.data != NULL ? (const char *)ty.data : "?",
               g->name,
               val.data != NULL ? (int)val.len : 1,
               val.data != NULL ? (const char *)val.data : "?");
        zeus_buf_free(&val);
        zeus_buf_free(&ty);
        shown++;
    }
    if (shown == 0u) {
        printf("  (no user globals)\n");
    }
}

static void dbg_print_help(void) {
    printf(
        "ZEUS Debugger Commands:\n"
        "  c, continue              Resume execution\n"
        "  n, next                  Step over (next line in current or caller frame)\n"
        "  s, step                  Step into function calls\n"
        "  fin, finish              Step out of current function\n"
        "  b <loc> [if <cond>]      Set breakpoint at <line>, <file>:<line>, or <func>\n"
        "  d [id], delete [id]      Delete breakpoint <id> (or all)\n"
        "  watch <expr>             Break whenever <expr> changes value\n"
        "  unwatch <id>             Delete watchpoint <id>\n"
        "  p <expr>, print <expr>   Evaluate & print variable, field, array, or C expression\n"
        "  ptype <expr>             Print C type of variable or field\n"
        "  locals / globals         List locals in active frame or user globals\n"
        "  bt, backtrace            Show call stack\n"
        "  up / down / frame <N>    Select call frame for inspection\n"
        "  l [line], list [line]    Show source lines around current or given line\n"
        "  info b|locals|globals|w  Inspect breakpoints, locals, globals, watchpoints\n"
        "  q, quit                  Exit debugger\n");
}

static bool dbg_read_cmd(DbgCli *d, char *buf, size_t cap) {
    if (d->init_cmd_idx < d->init_cmd_count) {
        const char *ic = d->init_cmds[d->init_cmd_idx++];
        (void)snprintf(buf, cap, "%s", ic);
        printf("(zdb) %s\n", buf);
        fflush(stdout);
        return true;
    }
    printf("(zdb) ");
    fflush(stdout);
    if (fgets(buf, (int)cap, stdin) == NULL) {
        return false;
    }
    size_t n = strlen(buf);
    while (n > 0u && (buf[n - 1u] == '\n' || buf[n - 1u] == '\r')) {
        buf[--n] = '\0';
    }
    return true;
}

/* =========================================================================
 * VM Debug Hook Callback (Interactive Prompt Loop)
 * ========================================================================= */

static ZeusInterpDebugAction dbg_cli_hook(ZeusInterpModule *im, ZeusInterpDebugEvent ev,
                                          const char *trap_msg,
                                          const ZeusInterpDebugFrame *frames, uint32_t frame_count,
                                          void *userdata) {
    (void)im;
    DbgCli *d = (DbgCli *)userdata;
    if (d == NULL || d->quit_requested || frame_count == 0u) {
        return ZEUS_DBG_ACT_TERMINATE;
    }

    const ZeusInterpDebugFrame *top = &frames[frame_count - 1u];
    bool should_stop = false;
    bool is_trap = false;
    DbgBreakpoint *hit_bp = NULL;
    DbgWatchpoint *hit_wp = NULL;
    char *wp_old = NULL;
    char *wp_new = NULL;

    if (ev == ZEUS_DBG_EV_TRAP || ev == ZEUS_DBG_EV_LIMIT) {
        should_stop = true;
        is_trap = true;
    } else {
        hit_bp = dbg_match_breakpoint(d, top);
        if (hit_bp != NULL) {
            should_stop = true;
        } else if (d->wp_count > 0u) {
            hit_wp = dbg_check_watchpoints(d, top, &wp_old, &wp_new);
            if (hit_wp != NULL) { should_stop = true; }
        }
        if (!should_stop) {
            if (d->step_mode == DBG_STEP_ENTRY) {
                should_stop = true;
            } else if (d->step_mode == DBG_STEP_IN) {
                should_stop = true;
            } else if (d->step_mode == DBG_STEP_OVER && frame_count <= d->step_target_depth) {
                should_stop = true;
            } else if (d->step_mode == DBG_STEP_OUT && frame_count < d->step_target_depth) {
                should_stop = true;
            }
        }
    }

    if (!should_stop) {
        return ZEUS_DBG_ACT_CONTINUE;
    }

    dbg_flush_program_stdout(d);
    d->selected_frame = 0u;

    if (is_trap) {
        printf("\n[TRAP] %s at %s() (%s:%u)\n",
               trap_msg != NULL ? trap_msg : "runtime trap",
               top->func_name != NULL ? top->func_name : "<anon>",
               top->src_file != NULL ? dbg_basename(top->src_file) : "<unknown>",
               top->line);
    } else if (hit_bp != NULL) {
        printf("Breakpoint %u hit at %s() (%s:%u)\n",
               hit_bp->id,
               top->func_name != NULL ? top->func_name : "<anon>",
               top->src_file != NULL ? dbg_basename(top->src_file) : "<unknown>",
               top->line);
    } else if (hit_wp != NULL) {
        printf("Watchpoint %u (%s) changed: %s -> %s at %s() (%s:%u)\n",
               hit_wp->id, hit_wp->expr,
               wp_old != NULL ? wp_old : "?",
               wp_new != NULL ? wp_new : "?",
               top->func_name != NULL ? top->func_name : "<anon>",
               top->src_file != NULL ? dbg_basename(top->src_file) : "<unknown>",
               top->line);
    } else if (d->step_mode == DBG_STEP_ENTRY) {
        printf("Stopped at entry %s() (%s:%u)\n",
               top->func_name != NULL ? top->func_name : "<anon>",
               top->src_file != NULL ? dbg_basename(top->src_file) : "<unknown>",
               top->line);
    } else {
        printf("Stopped at %s() (%s:%u)\n",
               top->func_name != NULL ? top->func_name : "<anon>",
               top->src_file != NULL ? dbg_basename(top->src_file) : "<unknown>",
               top->line);
    }
    free(wp_old);
    free(wp_new);

    dbg_print_source_lines(d, top->src_file, top->line, top->line, 2u);

    char line_buf[1024];
    for (;;) {
        if (!dbg_read_cmd(d, line_buf, sizeof(line_buf))) {
            d->quit_requested = true;
            return ZEUS_DBG_ACT_TERMINATE;
        }
        char *cmd = line_buf;
        while (*cmd != '\0' && isspace((unsigned char)*cmd)) { cmd++; }
        if (*cmd == '\0') {
            if (d->last_cmd[0] == '\0') { continue; }
            (void)snprintf(line_buf, sizeof(line_buf), "%s", d->last_cmd);
            cmd = line_buf;
        }

        /* Split first token & rest */
        char tok[64];
        size_t ti = 0u;
        while (cmd[ti] != '\0' && !isspace((unsigned char)cmd[ti]) && ti + 1u < sizeof(tok)) {
            tok[ti] = cmd[ti];
            ti++;
        }
        tok[ti] = '\0';
        const char *arg = cmd + ti;
        while (*arg != '\0' && isspace((unsigned char)*arg)) { arg++; }

        const ZeusInterpDebugFrame *sel_fr = &frames[frame_count - 1u - d->selected_frame];

        if (strcmp(tok, "q") == 0 || strcmp(tok, "quit") == 0 || strcmp(tok, "exit") == 0) {
            d->quit_requested = true;
            return ZEUS_DBG_ACT_TERMINATE;
        }
        if (strcmp(tok, "h") == 0 || strcmp(tok, "help") == 0 || strcmp(tok, "?") == 0) {
            dbg_print_help();
            continue;
        }
        if (strcmp(tok, "c") == 0 || strcmp(tok, "continue") == 0 || strcmp(tok, "cont") == 0) {
            if (is_trap) {
                printf("Program halted on trap; use 'bt'/'locals'/'p' to inspect or 'q' to exit.\n");
                continue;
            }
            (void)snprintf(d->last_cmd, sizeof(d->last_cmd), "c");
            d->step_mode = DBG_STEP_RUN;
            return ZEUS_DBG_ACT_CONTINUE;
        }
        if (strcmp(tok, "n") == 0 || strcmp(tok, "next") == 0) {
            if (is_trap) {
                printf("Program halted on trap; use 'bt'/'locals'/'p' to inspect or 'q' to exit.\n");
                continue;
            }
            (void)snprintf(d->last_cmd, sizeof(d->last_cmd), "n");
            d->step_mode = DBG_STEP_OVER;
            d->step_target_depth = frame_count;
            return ZEUS_DBG_ACT_CONTINUE;
        }
        if (strcmp(tok, "s") == 0 || strcmp(tok, "step") == 0) {
            if (is_trap) {
                printf("Program halted on trap; use 'bt'/'locals'/'p' to inspect or 'q' to exit.\n");
                continue;
            }
            (void)snprintf(d->last_cmd, sizeof(d->last_cmd), "s");
            d->step_mode = DBG_STEP_IN;
            d->step_target_depth = frame_count;
            return ZEUS_DBG_ACT_CONTINUE;
        }
        if (strcmp(tok, "fin") == 0 || strcmp(tok, "finish") == 0) {
            if (is_trap) {
                printf("Program halted on trap; use 'bt'/'locals'/'p' to inspect or 'q' to exit.\n");
                continue;
            }
            (void)snprintf(d->last_cmd, sizeof(d->last_cmd), "fin");
            d->step_mode = DBG_STEP_OUT;
            d->step_target_depth = frame_count;
            return ZEUS_DBG_ACT_CONTINUE;
        }
        if (strcmp(tok, "bt") == 0 || strcmp(tok, "backtrace") == 0 || strcmp(tok, "where") == 0) {
            dbg_print_backtrace(d, frames, frame_count);
            continue;
        }
        if (strcmp(tok, "up") == 0) {
            if (d->selected_frame + 1u < frame_count) {
                d->selected_frame++;
                sel_fr = &frames[frame_count - 1u - d->selected_frame];
                printf("#%u %s() at %s:%u\n", d->selected_frame,
                       sel_fr->func_name != NULL ? sel_fr->func_name : "<anon>",
                       sel_fr->src_file != NULL ? dbg_basename(sel_fr->src_file) : "<unknown>",
                       sel_fr->line);
                dbg_print_source_lines(d, sel_fr->src_file, sel_fr->line, sel_fr->line, 2u);
            } else {
                printf("Already at outermost frame #%u.\n", d->selected_frame);
            }
            continue;
        }
        if (strcmp(tok, "down") == 0) {
            if (d->selected_frame > 0u) {
                d->selected_frame--;
                sel_fr = &frames[frame_count - 1u - d->selected_frame];
                printf("#%u %s() at %s:%u\n", d->selected_frame,
                       sel_fr->func_name != NULL ? sel_fr->func_name : "<anon>",
                       sel_fr->src_file != NULL ? dbg_basename(sel_fr->src_file) : "<unknown>",
                       sel_fr->line);
                dbg_print_source_lines(d, sel_fr->src_file, sel_fr->line, sel_fr->line, 2u);
            } else {
                printf("Already at innermost frame #0.\n");
            }
            continue;
        }
        if (strcmp(tok, "f") == 0 || strcmp(tok, "frame") == 0) {
            if (arg[0] == '\0') {
                printf("#%u %s() at %s:%u\n", d->selected_frame,
                       sel_fr->func_name != NULL ? sel_fr->func_name : "<anon>",
                       sel_fr->src_file != NULL ? dbg_basename(sel_fr->src_file) : "<unknown>",
                       sel_fr->line);
            } else {
                uint32_t nf = (uint32_t)strtoul(arg, NULL, 10);
                if (nf < frame_count) {
                    d->selected_frame = nf;
                    sel_fr = &frames[frame_count - 1u - d->selected_frame];
                    printf("#%u %s() at %s:%u\n", d->selected_frame,
                           sel_fr->func_name != NULL ? sel_fr->func_name : "<anon>",
                           sel_fr->src_file != NULL ? dbg_basename(sel_fr->src_file) : "<unknown>",
                           sel_fr->line);
                } else {
                    printf("Frame #%u out of range (0..%u).\n", nf, frame_count - 1u);
                }
            }
            continue;
        }
        if (strcmp(tok, "l") == 0 || strcmp(tok, "list") == 0) {
            uint32_t center = (arg[0] != '\0') ? (uint32_t)strtoul(arg, NULL, 10) : sel_fr->line;
            dbg_print_source_lines(d, sel_fr->src_file, center, sel_fr->line, 5u);
            continue;
        }
        if (strcmp(tok, "b") == 0 || strcmp(tok, "break") == 0) {
            (void)dbg_add_breakpoint(d, arg, sel_fr->src_file);
            continue;
        }
        if (strcmp(tok, "d") == 0 || strcmp(tok, "delete") == 0) {
            if (arg[0] == '\0') {
                for (size_t i = 0u; i < d->bp_count; i++) { d->bps[i].enabled = false; }
                printf("All breakpoints deleted.\n");
            } else {
                uint32_t id = (uint32_t)strtoul(arg, NULL, 10);
                bool found = false;
                for (size_t i = 0u; i < d->bp_count; i++) {
                    if (d->bps[i].id == id && d->bps[i].enabled) {
                        d->bps[i].enabled = false;
                        found = true;
                        printf("Deleted breakpoint %u.\n", id);
                        break;
                    }
                }
                if (!found) { printf("No active breakpoint %u.\n", id); }
            }
            continue;
        }
        if (strcmp(tok, "watch") == 0 || strcmp(tok, "w") == 0) {
            if (arg[0] == '\0') {
                printf("Usage: watch <expr>\n");
                continue;
            }
            ZeusBuf init_v;
            zeus_buf_init(&init_v);
            bool ok = dbg_eval_expr_text(d, sel_fr, arg, &init_v, NULL);
            if (d->wp_count == d->wp_cap) {
                size_t ncap = d->wp_cap != 0u ? d->wp_cap * 2u : 8u;
                DbgWatchpoint *nw = (DbgWatchpoint *)zeus_realloc_array(
                    d->wps, ncap, sizeof(DbgWatchpoint));
                if (nw == NULL) { zeus_buf_free(&init_v); continue; }
                d->wps = nw;
                d->wp_cap = ncap;
            }
            DbgWatchpoint *wp = &d->wps[d->wp_count++];
            memset(wp, 0, sizeof(*wp));
            wp->id = ++d->next_wp_id;
            wp->expr = dbg_strdup(arg);
            wp->enabled = true;
            if (ok && init_v.data != NULL) {
                (void)zeus_buf_push_u8(&init_v, 0u);
                wp->last_val = dbg_strdup((const char *)init_v.data);
                wp->has_val = true;
                printf("Watchpoint %u set on '%s' (current = %s)\n", wp->id, wp->expr, wp->last_val);
            } else {
                printf("Watchpoint %u set on '%s'\n", wp->id, wp->expr);
            }
            zeus_buf_free(&init_v);
            continue;
        }
        if (strcmp(tok, "unwatch") == 0) {
            uint32_t id = (uint32_t)strtoul(arg, NULL, 10);
            bool found = false;
            for (size_t i = 0u; i < d->wp_count; i++) {
                if (d->wps[i].id == id && d->wps[i].enabled) {
                    d->wps[i].enabled = false;
                    found = true;
                    printf("Deleted watchpoint %u.\n", id);
                    break;
                }
            }
            if (!found) { printf("No active watchpoint %u.\n", id); }
            continue;
        }
        if (strcmp(tok, "p") == 0 || strcmp(tok, "print") == 0) {
            if (arg[0] == '\0') {
                printf("Usage: p <expr>\n");
                continue;
            }
            ZeusBuf val, ty;
            zeus_buf_init(&val);
            zeus_buf_init(&ty);
            if (dbg_eval_expr_text(d, sel_fr, arg, &val, &ty)) {
                printf("(%.*s) %.*s\n",
                       ty.data != NULL ? (int)ty.len : 1,
                       ty.data != NULL ? (const char *)ty.data : "?",
                       val.data != NULL ? (int)val.len : 1,
                       val.data != NULL ? (const char *)val.data : "?");
            } else {
                printf("Cannot evaluate '%s'\n", arg);
            }
            zeus_buf_free(&val);
            zeus_buf_free(&ty);
            continue;
        }
        if (strcmp(tok, "ptype") == 0) {
            if (arg[0] == '\0') { printf("Usage: ptype <expr>\n"); continue; }
            ZeusBuf ty;
            zeus_buf_init(&ty);
            if (dbg_eval_expr_text(d, sel_fr, arg, NULL, &ty)) {
                printf("type = %.*s\n",
                       ty.data != NULL ? (int)ty.len : 1,
                       ty.data != NULL ? (const char *)ty.data : "?");
            } else {
                printf("Cannot determine type of '%s'\n", arg);
            }
            zeus_buf_free(&ty);
            continue;
        }
        if (strcmp(tok, "locals") == 0) {
            dbg_print_locals(d, sel_fr);
            continue;
        }
        if (strcmp(tok, "globals") == 0) {
            dbg_print_globals(d);
            continue;
        }
        if (strcmp(tok, "info") == 0 || strcmp(tok, "i") == 0) {
            if (strcmp(arg, "b") == 0 || strcmp(arg, "break") == 0 ||
                strcmp(arg, "breakpoints") == 0) {
                uint32_t active = 0u;
                for (size_t i = 0u; i < d->bp_count; i++) {
                    const DbgBreakpoint *bp = &d->bps[i];
                    if (!bp->enabled) { continue; }
                    printf("  #%u %s:%u", bp->id,
                           bp->file != NULL ? dbg_basename(bp->file) : "<any>", bp->line);
                    if (bp->func_name != NULL) { printf(" (%s)", bp->func_name); }
                    if (bp->cond != NULL) { printf(" if %s", bp->cond); }
                    printf(" [hits=%u]\n", bp->hits);
                    active++;
                }
                if (active == 0u) { printf("  (no breakpoints)\n"); }
            } else if (strcmp(arg, "locals") == 0 || strcmp(arg, "l") == 0) {
                dbg_print_locals(d, sel_fr);
            } else if (strcmp(arg, "globals") == 0 || strcmp(arg, "g") == 0) {
                dbg_print_globals(d);
            } else if (strcmp(arg, "w") == 0 || strcmp(arg, "watch") == 0 ||
                       strcmp(arg, "watchpoints") == 0) {
                uint32_t active = 0u;
                for (size_t i = 0u; i < d->wp_count; i++) {
                    const DbgWatchpoint *wp = &d->wps[i];
                    if (!wp->enabled) { continue; }
                    printf("  #%u %s = %s\n", wp->id, wp->expr,
                           wp->has_val && wp->last_val != NULL ? wp->last_val : "<pending>");
                    active++;
                }
                if (active == 0u) { printf("  (no watchpoints)\n"); }
            } else {
                printf("Usage: info b | locals | globals | watch\n");
            }
            continue;
        }

        printf("Unknown command '%s'. Type 'help' for commands.\n", tok);
    }
}

/* =========================================================================
 * Entry Point (`zeus debug`)
 * ========================================================================= */

static void dbg_cli_free(DbgCli *d) {
    if (d->ctx != NULL) { zeus_free(d->ctx); }
    zeus_buf_free(&d->stdout_cap);
    for (size_t i = 0u; i < d->bp_count; i++) {
        free(d->bps[i].file);
        free(d->bps[i].func_name);
        free(d->bps[i].cond);
    }
    free(d->bps);
    for (size_t i = 0u; i < d->wp_count; i++) {
        free(d->wps[i].expr);
        free(d->wps[i].last_val);
    }
    free(d->wps);
    for (size_t i = 0u; i < d->src_file_count; i++) {
        free(d->src_files[i].path);
        free(d->src_files[i].text);
        free(d->src_files[i].line_offs);
    }
    free(d->src_files);
    free(d->init_cmds);
}

static void dbg_print_usage(void) {
    fprintf(stderr,
            "Usage: zeus debug [options] <file.c...|binary> [-- program-args...]\n"
            "       zeus debug -p <pid> [binary]\n"
            "       zeus debug --remote <host:port> [binary]\n"
            "\n"
            "Options:\n"
            "  --native                Force native OS debugger mode\n"
            "  -p, --pid <pid>         Attach to a running native process\n"
            "  --remote <host:port>    Connect to GDB RSP stub (qemu -g, gdbserver, debugserver)\n"
            "  -I <dir>, -isystem <d>  Add include search path (VM source mode)\n"
            "  -D <name>[=<val>]       Define preprocessor macro (VM source mode)\n"
            "  -U <name>               Undefine preprocessor macro (VM source mode)\n"
            "  -O0, -O1, -O2           Optimization level (default: -O0)\n"
            "  -std=c11 | -std=c23     C language standard\n"
            "  -fsafe-c                Enable Safe C safety checks & traps\n"
            "  -fsanitize=undefined    Enable built-in SSA UBSan traps\n"
            "  -ex <cmd>               Execute debugger command on startup (repeatable)\n"
            "  --step-limit=<N>        Abort infinite loops after N bytecode ops\n"
            "  -h, --help              Show this help\n");
}

static void dbg_diag_cb(const ZeusDiag *diag, void *userdata) {
    const ZeusContext *ctx = (const ZeusContext *)userdata;
    if (ctx != NULL) {
        zeus_print_diag(ctx, diag, stderr);
    } else {
        zeus_diag_print(diag, stderr);
    }
}

int zeus_debug_cli_main(int argc, char **argv) {
    DbgCli d;
    memset(&d, 0, sizeof(d));
    zeus_buf_init(&d.stdout_cap);
    d.step_mode = DBG_STEP_ENTRY;

    const char *inputs[128];
    size_t input_count = 0u;
    const char *prog_args[128];
    size_t prog_arg_count = 0u;
    uint64_t step_limit = 0u;
    ZeusOptLevel opt_level = ZEUS_OPT_O0;
    bool force_native = false;
    uint64_t attach_pid = 0u;
    const char *remote_addr = NULL;

    d.ctx = zeus_new();
    if (d.ctx == NULL) {
        fprintf(stderr, "zeus debug: out of memory\n");
        return 1;
    }
    zeus_set_diag_cb(d.ctx, dbg_diag_cb, d.ctx);
    dbg_add_default_sys_includes(d.ctx);

    bool in_prog_args = false;
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (in_prog_args) {
            if (prog_arg_count < 128u) { prog_args[prog_arg_count++] = a; }
            continue;
        }
        if (strcmp(a, "--") == 0) {
            in_prog_args = true;
            continue;
        }
        if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            dbg_print_usage();
            dbg_cli_free(&d);
            return 0;
        }
        if (strcmp(a, "--native") == 0) { force_native = true; continue; }
        if ((strcmp(a, "-p") == 0 || strcmp(a, "--pid") == 0) && i + 1 < argc) {
            attach_pid = (uint64_t)strtoull(argv[++i], NULL, 10);
            force_native = true;
            continue;
        }
        if (strcmp(a, "--remote") == 0 && i + 1 < argc) {
            remote_addr = argv[++i];
            force_native = true;
            continue;
        }
        if (strncmp(a, "--remote=", 9u) == 0) {
            remote_addr = a + 9;
            force_native = true;
            continue;
        }
        if (strcmp(a, "-O0") == 0) { opt_level = ZEUS_OPT_O0; continue; }
        if (strcmp(a, "-O1") == 0) { opt_level = ZEUS_OPT_O1; continue; }
        if (strcmp(a, "-O2") == 0) { opt_level = ZEUS_OPT_O2; continue; }
        if (strcmp(a, "-fsafe-c") == 0) { d.safec_on = true; continue; }
        if (strcmp(a, "-std=c23") == 0 || strcmp(a, "-std=c2x") == 0) { d.c23_on = true; continue; }
        if (strcmp(a, "-std=c11") == 0) { d.c23_on = false; continue; }
        if (strcmp(a, "-fsanitize=undefined") == 0) { d.ubsan_on = true; continue; }
        if (strncmp(a, "--step-limit=", 13u) == 0) {
            step_limit = (uint64_t)strtoull(a + 13, NULL, 10);
            continue;
        }
        if (strcmp(a, "-ex") == 0 && i + 1 < argc) {
            char **nc = (char **)zeus_realloc_array(d.init_cmds, d.init_cmd_count + 1u, sizeof(char *));
            if (nc != NULL) {
                d.init_cmds = nc;
                d.init_cmds[d.init_cmd_count++] = argv[++i];
            }
            continue;
        }
        if (strcmp(a, "-I") == 0 && i + 1 < argc) {
            (void)zeus_add_include_path(d.ctx, argv[++i]);
            continue;
        }
        if (strncmp(a, "-I", 2u) == 0 && a[2] != '\0') {
            (void)zeus_add_include_path(d.ctx, a + 2);
            continue;
        }
        if (strcmp(a, "-isystem") == 0 && i + 1 < argc) {
            (void)zeus_add_system_include_path(d.ctx, argv[++i]);
            continue;
        }
        if (strcmp(a, "-D") == 0 && i + 1 < argc) {
            const char *spec = argv[++i];
            const char *eq = strchr(spec, '=');
            if (eq != NULL) {
                char nm[256];
                size_t nl = (size_t)(eq - spec);
                if (nl >= sizeof(nm)) { nl = sizeof(nm) - 1u; }
                memcpy(nm, spec, nl);
                nm[nl] = '\0';
                (void)zeus_define_macro(d.ctx, nm, eq + 1);
            } else {
                (void)zeus_define_macro(d.ctx, spec, "1");
            }
            continue;
        }
        if (strncmp(a, "-D", 2u) == 0 && a[2] != '\0') {
            const char *spec = a + 2;
            const char *eq = strchr(spec, '=');
            if (eq != NULL) {
                char nm[256];
                size_t nl = (size_t)(eq - spec);
                if (nl >= sizeof(nm)) { nl = sizeof(nm) - 1u; }
                memcpy(nm, spec, nl);
                nm[nl] = '\0';
                (void)zeus_define_macro(d.ctx, nm, eq + 1);
            } else {
                (void)zeus_define_macro(d.ctx, spec, "1");
            }
            continue;
        }
        if (strcmp(a, "-U") == 0 && i + 1 < argc) {
            (void)zeus_undef_macro(d.ctx, argv[++i]);
            continue;
        }
        if (strncmp(a, "-U", 2u) == 0 && a[2] != '\0') {
            (void)zeus_undef_macro(d.ctx, a + 2);
            continue;
        }
        if (a[0] == '-') {
            fprintf(stderr, "zeus debug: unknown option '%s'\n", a);
            dbg_cli_free(&d);
            return 1;
        }
        if (input_count < 128u) {
            inputs[input_count++] = a;
        }
    }

    if (force_native || (input_count == 1u && zeus_debug_is_native_binary(inputs[0]))) {
        DbgNativeOpts nopts;
        memset(&nopts, 0, sizeof(nopts));
        nopts.exe_path = input_count > 0u ? inputs[0] : NULL;
        nopts.attach_pid = attach_pid;
        nopts.remote_addr = remote_addr;
        nopts.prog_args = prog_args;
        nopts.prog_arg_count = prog_arg_count;
        nopts.ex_cmds = (const char *const *)d.init_cmds;
        nopts.ex_count = d.init_cmd_count;
        int nrc = zeus_debug_native_run(&nopts);
        dbg_cli_free(&d);
        return nrc;
    }

    if (input_count == 0u) {
        dbg_print_usage();
        dbg_cli_free(&d);
        return 1;
    }

    d.primary_file = inputs[0];
    (void)zeus_set_opt_level(d.ctx, opt_level);
    zeus_set_debug_info(d.ctx, true);
    if (d.c23_on) { zeus_set_std(d.ctx, ZEUS_STD_C23); }
    if (d.ubsan_on) { zeus_set_ubsan(d.ctx, ZEUS_UBSAN_ALL); }
    if (d.safec_on) { zeus_set_safe_c(d.ctx, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_RUNTIME); }
    if (step_limit > 0u) { zeus_interp_set_step_limit(d.ctx, step_limit); }

    ZeusStatus st = ZEUS_OK;
    for (size_t i = 0u; i < input_count && st == ZEUS_OK; i++) {
        st = zeus_add_file(d.ctx, inputs[i]);
    }
    if (st == ZEUS_OK) {
        st = zeus_interp_finalize(d.ctx);
    }
    if (st != ZEUS_OK) {
        fprintf(stderr, "zeus debug: compilation failed\n");
        dbg_cli_free(&d);
        return 1;
    }

    d.ctx->interp.stdout_capture = &d.stdout_cap;
    d.ctx->interp.debug_active = true;
    d.ctx->interp.debug_hook = dbg_cli_hook;
    d.ctx->interp.debug_ud = &d;

    printf("ZEUS Debugger (zero-ptrace C11/Safe-C VM) — loaded %s\n", dbg_basename(d.primary_file));
    printf("Type 'help' for commands.\n");
    fflush(stdout);

    st = zeus_interp_run_constructors(d.ctx);
    int exit_rc = 0;
    if (st == ZEUS_OK) {
        char *margv[130];
        size_t margc = 0u;
        margv[margc++] = (char *)(uintptr_t)d.primary_file;
        for (size_t i = 0u; i < prog_arg_count && margc < 129u; i++) {
            margv[margc++] = (char *)(uintptr_t)prog_args[i];
        }
        margv[margc] = NULL;

        ZeusVal margs[2];
        margs[0] = zeus_val_i64((int64_t)margc);
        margs[1] = zeus_val_ptr(margv);
        (void)zeus_interp_allow_host_region(d.ctx, margv, (margc + 1u) * sizeof(char *), false);
        for (size_t i = 0u; i < margc; i++) {
            (void)zeus_interp_allow_host_region(d.ctx, margv[i], strlen(margv[i]) + 1u, false);
        }

        ZeusVal mret = zeus_val_void();
        st = zeus_interp_call(d.ctx, "main", margs, 2u, &mret);

        for (size_t i = 0u; i < margc; i++) {
            (void)zeus_interp_revoke_host_region(d.ctx, margv[i]);
        }
        (void)zeus_interp_revoke_host_region(d.ctx, margv);

        dbg_flush_program_stdout(&d);
        if (st == ZEUS_OK) {
            exit_rc = (int)mret.i64;
            (void)zeus_interp_run_destructors(d.ctx);
            dbg_flush_program_stdout(&d);
            printf("Program exited with code %d.\n", exit_rc);
        } else if (d.quit_requested) {
            printf("Debug session terminated.\n");
        } else {
            printf("Program stopped with status %d.\n", (int)st);
            exit_rc = 1;
        }
    }

    dbg_cli_free(&d);
    return exit_rc;
}
