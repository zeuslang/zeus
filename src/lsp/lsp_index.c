#if !defined(_WIN32)
#  if !defined(_POSIX_C_SOURCE)
#    define _POSIX_C_SOURCE 200809L
#  endif
#  if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#    define _DARWIN_C_SOURCE
#  endif
#endif

#include "lsp/lsp_index.h"
#include "core/zeus_core.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#  include <sys/stat.h>
#  include <windows.h>
#else
#  include <dirent.h>
#  include <sys/stat.h>
#endif

/* =========================================================================
 * Internal Helpers
 * ========================================================================= */

static uint32_t idx_fnv1a(const char *s) {
    uint32_t h = 2166136261u;
    if (s != NULL) {
        for (const unsigned char *p = (const unsigned char *)s; *p != 0u; p++) {
            h ^= (uint32_t)(*p);
            h *= 16777619u;
        }
    }
    return h != 0u ? h : 1u;
}

static char *idx_strdup(const char *s) {
    if (s == NULL) { return NULL; }
    size_t n = strlen(s);
    char *p = (char *)malloc(n + 1u);
    if (p == NULL) { return NULL; }
    memcpy(p, s, n + 1u);
    return p;
}

static bool idx_stat_file(const char *path, int64_t *out_sec, int64_t *out_nsec,
                          int64_t *out_size, bool *out_is_reg) {
    if (out_sec != NULL) { *out_sec = 0; }
    if (out_nsec != NULL) { *out_nsec = 0; }
    if (out_size != NULL) { *out_size = 0; }
    if (out_is_reg != NULL) { *out_is_reg = false; }
    if (path == NULL || path[0] == '\0') { return false; }
#if defined(_WIN32)
    struct _stat64 st;
    if (_stat64(path, &st) != 0) { return false; }
    if (out_sec != NULL) { *out_sec = (int64_t)st.st_mtime; }
    if (out_nsec != NULL) { *out_nsec = 0; }
    if (out_size != NULL) { *out_size = (int64_t)st.st_size; }
    if (out_is_reg != NULL) { *out_is_reg = (st.st_mode & _S_IFREG) != 0; }
    return true;
#else
    struct stat st;
    if (stat(path, &st) != 0) { return false; }
    if (out_sec != NULL) { *out_sec = (int64_t)st.st_mtime; }
#  if defined(__APPLE__)
    if (out_nsec != NULL) { *out_nsec = (int64_t)st.st_mtimespec.tv_nsec; }
#  elif defined(__linux__)
    if (out_nsec != NULL) { *out_nsec = (int64_t)st.st_mtim.tv_nsec; }
#  else
    if (out_nsec != NULL) { *out_nsec = 0; }
#  endif
    if (out_size != NULL) { *out_size = (int64_t)st.st_size; }
    if (out_is_reg != NULL) { *out_is_reg = S_ISREG(st.st_mode); }
    return true;
#endif
}

static char *idx_read_file(const char *path, size_t *out_len) {
    *out_len = 0u;
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) { return NULL; }
    if (fseek(fp, 0, SEEK_END) != 0) { (void)fclose(fp); return NULL; }
    long sz = ftell(fp);
    if (sz < 0 || sz > (long)(32u * 1024u * 1024u) || fseek(fp, 0, SEEK_SET) != 0) {
        (void)fclose(fp);
        return NULL;
    }
    size_t ulen = (size_t)sz;
    char *buf = (char *)malloc(ulen + 1u);
    if (buf == NULL) { (void)fclose(fp); return NULL; }
    size_t nr = ulen > 0u ? fread(buf, 1u, ulen, fp) : 0u;
    (void)fclose(fp);
    buf[nr] = '\0';
    *out_len = nr;
    return buf;
}

static bool idx_is_system_file(const char *path, const char *const *sys_dirs, size_t sys_cnt) {
    if (path == NULL || path[0] == '\0' || path[0] == '<') { return true; }
    if (strncmp(path, "/usr/", 5u) == 0 ||
        strncmp(path, "/Library/", 9u) == 0 ||
        strncmp(path, "/Applications/", 14u) == 0 ||
        strncmp(path, "/System/", 8u) == 0 ||
        strstr(path, "/zeus_builtin/") != NULL) {
        return true;
    }
    for (size_t i = 0u; i < sys_cnt; i++) {
        if (sys_dirs[i] == NULL || sys_dirs[i][0] == '\0') { continue; }
        size_t dl = strlen(sys_dirs[i]);
        if (strncmp(path, sys_dirs[i], dl) == 0 &&
            (path[dl] == '/' || path[dl] == '\\' || path[dl] == '\0')) {
            return true;
        }
    }
    return false;
}

/* =========================================================================
 * Incremental Header / File Content Cache
 * ========================================================================= */

void lsp_file_cache_init(LspFileCache *fc, LspOpenDocOverlayFn overlay_cb, void *overlay_ud) {
    memset(fc, 0, sizeof(*fc));
    fc->epoch = 1u;
    fc->overlay_cb = overlay_cb;
    fc->overlay_ud = overlay_ud;
}

void lsp_file_cache_free(LspFileCache *fc) {
    if (fc == NULL) { return; }
    for (size_t i = 0u; i < fc->cap; i++) {
        free(fc->slots[i].path);
        free(fc->slots[i].buf);
    }
    free(fc->slots);
    memset(fc, 0, sizeof(*fc));
}

void lsp_file_cache_next_epoch(LspFileCache *fc) {
    if (fc == NULL) { return; }
    fc->epoch++;
    if (fc->epoch == 0u) {
        for (size_t i = 0u; i < fc->cap; i++) {
            fc->slots[i].checked_epoch = 0u;
        }
        fc->epoch = 1u;
    }
}

static bool fc_ensure_cap(LspFileCache *fc) {
    if (fc->slots != NULL && (fc->count + 1u) * 2u < fc->cap) {
        return true;
    }
    size_t ncap = (fc->cap != 0u) ? (fc->cap * 2u) : 256u;
    if (ncap < fc->cap) { return false; }
    LspFileCacheEntry *ns = (LspFileCacheEntry *)calloc(ncap, sizeof(LspFileCacheEntry));
    if (ns == NULL) { return false; }
    size_t mask = ncap - 1u;
    for (size_t i = 0u; i < fc->cap; i++) {
        if (fc->slots[i].path == NULL) { continue; }
        size_t s = (size_t)fc->slots[i].hash & mask;
        while (ns[s].path != NULL) { s = (s + 1u) & mask; }
        ns[s] = fc->slots[i];
    }
    free(fc->slots);
    fc->slots = ns;
    fc->cap = ncap;
    return true;
}

void lsp_file_cache_invalidate(LspFileCache *fc, const char *path) {
    if (fc == NULL || path == NULL || fc->slots == NULL || fc->cap == 0u) { return; }
    uint32_t h = idx_fnv1a(path);
    size_t mask = fc->cap - 1u;
    size_t s = (size_t)h & mask;
    for (;;) {
        LspFileCacheEntry *e = &fc->slots[s];
        if (e->path == NULL) { return; }
        if (e->hash == h && strcmp(e->path, path) == 0) {
            e->checked_epoch = 0u;
            e->mtime_sec = -1;
            return;
        }
        s = (s + 1u) & mask;
    }
}

bool lsp_file_cache_cpp_cb(const char *path, const char **out_buf, size_t *out_len,
                           bool *out_not_found, void *userdata) {
    LspFileCache *fc = (LspFileCache *)userdata;
    if (fc == NULL || path == NULL || path[0] == '\0') { return false; }
    if (out_buf != NULL) { *out_buf = NULL; }
    if (out_len != NULL) { *out_len = 0u; }
    if (out_not_found != NULL) { *out_not_found = false; }

    /* 1. Unsaved open LSP document overlay always takes priority under its real path */
    if (fc->overlay_cb != NULL) {
        const char *obuf = NULL;
        size_t olen = 0u;
        if (fc->overlay_cb(path, &obuf, &olen, fc->overlay_ud)) {
            if (out_buf != NULL) { *out_buf = obuf; }
            if (out_len != NULL) { *out_len = olen; }
            fc->stat_hits++;
            return true;
        }
    }

    if (!fc_ensure_cap(fc)) { return false; }
    uint32_t h = idx_fnv1a(path);
    size_t mask = fc->cap - 1u;
    size_t s = (size_t)h & mask;
    LspFileCacheEntry *e = NULL;
    for (;;) {
        if (fc->slots[s].path == NULL) {
            e = &fc->slots[s];
            e->path = idx_strdup(path);
            if (e->path == NULL) { return false; }
            e->hash = h;
            e->checked_epoch = 0u;
            e->mtime_sec = -1;
            fc->count++;
            break;
        }
        if (fc->slots[s].hash == h && strcmp(fc->slots[s].path, path) == 0) {
            e = &fc->slots[s];
            break;
        }
        s = (s + 1u) & mask;
    }

    if (e->checked_epoch != fc->epoch) {
        int64_t msec = 0, mnsec = 0, msz = 0;
        bool is_reg = false;
        bool ok_st = idx_stat_file(path, &msec, &mnsec, &msz, &is_reg) && is_reg;
        e->checked_epoch = fc->epoch;
        if (!ok_st) {
            free(e->buf);
            e->buf = NULL;
            e->len = 0u;
            e->exists = false;
            e->mtime_sec = -1;
            e->mtime_nsec = 0;
            e->file_size = 0;
        } else if (!e->exists || e->buf == NULL ||
                   e->mtime_sec != msec || e->mtime_nsec != mnsec || e->file_size != msz) {
            size_t flen = 0u;
            char *fbuf = idx_read_file(path, &flen);
            free(e->buf);
            e->buf = fbuf;
            e->len = flen;
            e->exists = (fbuf != NULL);
            e->mtime_sec = msec;
            e->mtime_nsec = mnsec;
            e->file_size = msz;
            fc->read_misses++;
        } else {
            fc->stat_hits++;
        }
    } else {
        fc->stat_hits++;
    }

    if (!e->exists) {
        if (out_not_found != NULL) { *out_not_found = true; }
        return true;
    }
    if (out_buf != NULL) { *out_buf = e->buf; }
    if (out_len != NULL) { *out_len = e->len; }
    return true;
}

/* =========================================================================
 * Cross-TU Workspace Symbol & Reference Index
 * ========================================================================= */

void lsp_index_init(LspWorkspaceIndex *idx) {
    memset(idx, 0, sizeof(*idx));
    idx->next_tu_id = 1u;
}

static void tu_slice_free(LspTuSlice *tu) {
    if (tu == NULL) { return; }
    free(tu->tu_path);
    free(tu->syms);
    free(tu->refs);
    zeus_arena_free(&tu->arena);
    free(tu);
}

void lsp_index_free(LspWorkspaceIndex *idx) {
    if (idx == NULL) { return; }
    for (size_t i = 0u; i < idx->tu_count; i++) {
        tu_slice_free(idx->tus[i]);
    }
    free(idx->tus);
    free(idx->flat_syms);
    free(idx->sym_buckets);
    free(idx->flat_refs);
    free(idx->ref_buckets);
    memset(idx, 0, sizeof(*idx));
}

static void tu_add_sym(LspTuSlice *tu, const char *name, const char *owner_tag,
                       ZeusSourceLoc loc, LspSymKind kind, bool is_def, bool is_static) {
    if (name == NULL || name[0] == '\0' || loc.filename == NULL || loc.line == 0u) { return; }
    if (tu->sym_count >= tu->sym_cap) {
        size_t nc = tu->sym_cap != 0u ? (tu->sym_cap * 2u) : 64u;
        LspIndexSym *ns = (LspIndexSym *)zeus_realloc_array(tu->syms, nc, sizeof(LspIndexSym));
        if (ns == NULL) { return; }
        tu->syms = ns;
        tu->sym_cap = nc;
    }
    LspIndexSym *s = &tu->syms[tu->sym_count++];
    s->name = zeus_arena_strdup(&tu->arena, name);
    s->owner_tag = (owner_tag != NULL && owner_tag[0] != '\0')
                       ? zeus_arena_strdup(&tu->arena, owner_tag)
                       : NULL;
    s->fs_path = zeus_arena_strdup(&tu->arena, loc.filename);
    s->line = loc.line;
    s->col = loc.col > 0u ? loc.col : 1u;
    s->len = (uint32_t)strlen(name);
    s->kind = kind;
    s->is_definition = is_def;
    s->is_static = is_static;
    s->tu_id = tu->tu_id;
}

static void tu_add_ref(LspTuSlice *tu, const char *name, const char *owner_tag,
                       ZeusSourceLoc loc, LspSymKind kind, bool is_def) {
    if (name == NULL || name[0] == '\0' || loc.filename == NULL || loc.line == 0u) { return; }
    if (tu->ref_count >= tu->ref_cap) {
        size_t nc = tu->ref_cap != 0u ? (tu->ref_cap * 2u) : 128u;
        LspIndexRef *nr = (LspIndexRef *)zeus_realloc_array(tu->refs, nc, sizeof(LspIndexRef));
        if (nr == NULL) { return; }
        tu->refs = nr;
        tu->ref_cap = nc;
    }
    LspIndexRef *r = &tu->refs[tu->ref_count++];
    r->name = zeus_arena_strdup(&tu->arena, name);
    r->owner_tag = (owner_tag != NULL && owner_tag[0] != '\0')
                       ? zeus_arena_strdup(&tu->arena, owner_tag)
                       : NULL;
    r->fs_path = zeus_arena_strdup(&tu->arena, loc.filename);
    r->line = loc.line;
    r->col = loc.col > 0u ? loc.col : 1u;
    r->len = (uint32_t)strlen(name);
    r->kind = kind;
    r->is_def = is_def;
    r->tu_id = tu->tu_id;
}

static const char *type_owner_tag(const ZeusType *ty) {
    if (ty == NULL) { return NULL; }
    if (ty->kind == TY_PTR && ty->base != NULL) { ty = ty->base; }
    if (ty->canon != NULL) { ty = ty->canon; }
    if ((ty->kind == TY_STRUCT || ty->kind == TY_UNION) &&
        ty->tag.ptr != NULL && ty->tag.len > 0u) {
        return ty->tag.ptr;
    }
    return NULL;
}

typedef struct AstWalkCtx {
    LspTuSlice *tu;
    const char *const *sys_dirs;
    size_t sys_dir_count;
} AstWalkCtx;

static void walk_stmt_refs(AstWalkCtx *wc, const ZeusStmt *st, uint32_t depth);
static void walk_init_refs(AstWalkCtx *wc, const ZeusInit *in, uint32_t depth);

static void walk_expr_refs(AstWalkCtx *wc, const ZeusExpr *e, uint32_t depth) {
    if (e == NULL || depth > 128u) { return; }
    switch (e->kind) {
        case EXPR_GLOBAL:
            if (e->global != NULL && e->global->name.ptr != NULL &&
                !idx_is_system_file(e->loc.filename, wc->sys_dirs, wc->sys_dir_count)) {
                tu_add_ref(wc->tu, e->global->name.ptr, NULL, e->loc, LSP_SK_GLOBAL, false);
            }
            break;
        case EXPR_FUNC_REF:
            if (e->func_ref != NULL && e->func_ref->name.ptr != NULL &&
                !idx_is_system_file(e->loc.filename, wc->sys_dirs, wc->sys_dir_count)) {
                tu_add_ref(wc->tu, e->func_ref->name.ptr, NULL, e->loc, LSP_SK_FUNC, false);
            }
            break;
        case EXPR_MEMBER: {
            walk_expr_refs(wc, e->member.base, depth + 1u);
            if (e->member.field != NULL && e->member.field->name.ptr != NULL) {
                ZeusSourceLoc floc = e->loc;
                if (e->member.field_line > 0u) {
                    floc.line = e->member.field_line;
                    floc.col = e->member.field_col;
                }
                if (!idx_is_system_file(floc.filename, wc->sys_dirs, wc->sys_dir_count)) {
                    const char *otag = (e->member.base != NULL)
                                           ? type_owner_tag(e->member.base->type)
                                           : NULL;
                    tu_add_ref(wc->tu, e->member.field->name.ptr, otag, floc, LSP_SK_FIELD, false);
                }
            }
            break;
        }
        case EXPR_UNARY:
        case EXPR_POST_INC:
        case EXPR_POST_DEC:
            walk_expr_refs(wc, e->unary.operand, depth + 1u);
            break;
        case EXPR_BINARY:
            walk_expr_refs(wc, e->binary.lhs, depth + 1u);
            walk_expr_refs(wc, e->binary.rhs, depth + 1u);
            break;
        case EXPR_ASSIGN:
            walk_expr_refs(wc, e->assign.lhs, depth + 1u);
            walk_expr_refs(wc, e->assign.rhs, depth + 1u);
            break;
        case EXPR_TERNARY:
            walk_expr_refs(wc, e->ternary.cond, depth + 1u);
            walk_expr_refs(wc, e->ternary.then_expr, depth + 1u);
            walk_expr_refs(wc, e->ternary.else_expr, depth + 1u);
            break;
        case EXPR_CALL:
            walk_expr_refs(wc, e->call.callee, depth + 1u);
            for (uint32_t i = 0u; i < e->call.arg_count; i++) {
                walk_expr_refs(wc, e->call.args[i], depth + 1u);
            }
            break;
        case EXPR_CAST:
            walk_expr_refs(wc, e->cast.operand, depth + 1u);
            break;
        case EXPR_COMMA:
            walk_expr_refs(wc, e->comma.lhs, depth + 1u);
            walk_expr_refs(wc, e->comma.rhs, depth + 1u);
            break;
        case EXPR_COMPOUND_LIT:
            walk_init_refs(wc, e->compound_lit.init, depth + 1u);
            break;
        case EXPR_VA_ARG:
            walk_expr_refs(wc, e->va_arg_expr.ap, depth + 1u);
            break;
        case EXPR_SAFEC_TAKE:
            walk_expr_refs(wc, e->safec_take.lval, depth + 1u);
            break;
        case EXPR_SAFEC_INTRINSIC:
            walk_expr_refs(wc, e->safec_intr.arg0, depth + 1u);
            walk_expr_refs(wc, e->safec_intr.arg1, depth + 1u);
            walk_expr_refs(wc, e->safec_intr.arg2, depth + 1u);
            break;
        case EXPR_STMT_EXPR:
            walk_stmt_refs(wc, e->stmt_expr.block, depth + 1u);
            walk_expr_refs(wc, e->stmt_expr.result, depth + 1u);
            break;
        default:
            break;
    }
}

static void walk_init_refs(AstWalkCtx *wc, const ZeusInit *in, uint32_t depth) {
    if (in == NULL || depth > 64u) { return; }
    if (in->kind == INIT_EXPR) {
        walk_expr_refs(wc, in->expr, depth + 1u);
    } else if (in->kind == INIT_LIST) {
        for (const ZeusInitItem *it = in->items; it != NULL; it = it->next) {
            walk_init_refs(wc, it->value, depth + 1u);
        }
    }
}

static void walk_stmt_refs(AstWalkCtx *wc, const ZeusStmt *st, uint32_t depth) {
    if (st == NULL || depth > 128u) { return; }
    switch (st->kind) {
        case STMT_BLOCK:
            for (const ZeusStmt *c = st->block.first; c != NULL; c = c->next) {
                walk_stmt_refs(wc, c, depth + 1u);
            }
            break;
        case STMT_EXPR:
            walk_expr_refs(wc, st->expr, depth + 1u);
            break;
        case STMT_VAR_DECL:
            walk_init_refs(wc, st->var_decl.init, depth + 1u);
            break;
        case STMT_RETURN:
            walk_expr_refs(wc, st->ret.value, depth + 1u);
            break;
        case STMT_IF:
            walk_expr_refs(wc, st->if_stmt.cond, depth + 1u);
            walk_stmt_refs(wc, st->if_stmt.then_stmt, depth + 1u);
            walk_stmt_refs(wc, st->if_stmt.else_stmt, depth + 1u);
            break;
        case STMT_WHILE:
            walk_expr_refs(wc, st->loop.cond, depth + 1u);
            walk_stmt_refs(wc, st->loop.body, depth + 1u);
            break;
        case STMT_DO_WHILE:
            walk_stmt_refs(wc, st->loop.body, depth + 1u);
            walk_expr_refs(wc, st->loop.cond, depth + 1u);
            break;
        case STMT_FOR:
            walk_stmt_refs(wc, st->for_stmt.init, depth + 1u);
            walk_expr_refs(wc, st->for_stmt.cond, depth + 1u);
            walk_expr_refs(wc, st->for_stmt.post, depth + 1u);
            walk_stmt_refs(wc, st->for_stmt.body, depth + 1u);
            break;
        case STMT_SWITCH:
            walk_expr_refs(wc, st->switch_stmt.cond, depth + 1u);
            walk_stmt_refs(wc, st->switch_stmt.body, depth + 1u);
            break;
        case STMT_CASE:
        case STMT_DEFAULT:
            walk_stmt_refs(wc, st->case_stmt.body, depth + 1u);
            break;
        case STMT_LABEL:
            walk_stmt_refs(wc, st->label_stmt.body, depth + 1u);
            break;
        case STMT_GOTO_EXPR:
            walk_expr_refs(wc, st->goto_expr.target, depth + 1u);
            break;
        default:
            break;
    }
}

/* Lightweight hash set for token-level type/enum reference scanning */
typedef struct TokSymEntry {
    const char *name;
    uint32_t hash;
    LspSymKind kind;
} TokSymEntry;

static void tok_sym_put(TokSymEntry *tab, size_t cap, const char *name, LspSymKind kind) {
    if (name == NULL || name[0] == '\0' || cap == 0u) { return; }
    uint32_t h = idx_fnv1a(name);
    size_t mask = cap - 1u;
    size_t s = (size_t)h & mask;
    for (;;) {
        if (tab[s].name == NULL) {
            tab[s].name = name;
            tab[s].hash = h;
            tab[s].kind = kind;
            return;
        }
        if (tab[s].hash == h && strcmp(tab[s].name, name) == 0) { return; }
        s = (s + 1u) & mask;
    }
}

static bool tok_sym_find(const TokSymEntry *tab, size_t cap, const char *name,
                         LspSymKind *out_kind) {
    if (tab == NULL || cap == 0u || name == NULL || name[0] == '\0') { return false; }
    uint32_t h = idx_fnv1a(name);
    size_t mask = cap - 1u;
    size_t s = (size_t)h & mask;
    for (;;) {
        if (tab[s].name == NULL) { return false; }
        if (tab[s].hash == h && strcmp(tab[s].name, name) == 0) {
            *out_kind = tab[s].kind;
            return true;
        }
        s = (s + 1u) & mask;
    }
}

void lsp_index_update_tu(LspWorkspaceIndex *idx, const char *tu_path,
                         const ZeusProgram *prog, const ZeusTokenList *toks,
                         const char *const *sys_dirs, size_t sys_dir_count) {
    if (idx == NULL || tu_path == NULL || prog == NULL) { return; }

    /* Find or allocate TU slice slot */
    size_t slot = idx->tu_count;
    for (size_t i = 0u; i < idx->tu_count; i++) {
        if (strcmp(idx->tus[i]->tu_path, tu_path) == 0) {
            slot = i;
            break;
        }
    }

    LspTuSlice *tu = (LspTuSlice *)calloc(1u, sizeof(LspTuSlice));
    if (tu == NULL) { return; }
    tu->tu_path = idx_strdup(tu_path);
    if (tu->tu_path == NULL) { free(tu); return; }
    tu->tu_id = (slot < idx->tu_count) ? idx->tus[slot]->tu_id : idx->next_tu_id++;
    zeus_arena_init(&tu->arena, 8192u);
    (void)idx_stat_file(tu_path, &tu->mtime_sec, &tu->mtime_nsec, &tu->file_size, NULL);

    /* Count non-system types + enum constants for token reference scan table */
    size_t tsym_cnt = 0u;
    for (const ZeusTypeDecl *td = prog->type_decls; td != NULL; td = td->next) {
        if (td->name.ptr != NULL && td->loc.line > 0u &&
            !idx_is_system_file(td->loc.filename, sys_dirs, sys_dir_count)) {
            tsym_cnt++;
        }
    }
    for (const ZeusEnumConstDecl *ed = prog->enum_decls; ed != NULL; ed = ed->next) {
        if (ed->name.ptr != NULL && ed->loc.line > 0u &&
            !idx_is_system_file(ed->loc.filename, sys_dirs, sys_dir_count)) {
            tsym_cnt++;
        }
    }
    size_t ttab_cap = 0u;
    TokSymEntry *ttab = NULL;
    if (toks != NULL && tsym_cnt > 0u) {
        ttab_cap = 64u;
        while (ttab_cap < tsym_cnt * 3u) { ttab_cap *= 2u; }
        ttab = (TokSymEntry *)calloc(ttab_cap, sizeof(TokSymEntry));
    }

    /* 1. Extract type declarations & struct/union field declarations */
    for (const ZeusTypeDecl *td = prog->type_decls; td != NULL; td = td->next) {
        if (td->name.ptr == NULL || td->loc.line == 0u) { continue; }
        if (idx_is_system_file(td->loc.filename, sys_dirs, sys_dir_count)) { continue; }
        LspSymKind sk = LSP_SK_TYPEDEF;
        if (!td->is_typedef && td->type != NULL) {
            if (td->type->kind == TY_STRUCT) { sk = LSP_SK_STRUCT; }
            else if (td->type->kind == TY_UNION) { sk = LSP_SK_UNION; }
            else if (td->type->kind == TY_ENUM) { sk = LSP_SK_ENUM; }
        }
        bool is_def = td->is_typedef || (td->type != NULL && td->type->is_complete);
        tu_add_sym(tu, td->name.ptr, NULL, td->loc, sk, is_def, false);
        tu_add_ref(tu, td->name.ptr, NULL, td->loc, sk, true);
        if (ttab != NULL) { tok_sym_put(ttab, ttab_cap, td->name.ptr, sk); }

        if (td->type != NULL && (td->type->kind == TY_STRUCT || td->type->kind == TY_UNION)) {
            const char *otag = (td->type->tag.ptr != NULL && td->type->tag.len > 0u)
                                   ? td->type->tag.ptr
                                   : td->name.ptr;
            for (const ZeusField *f = td->type->fields; f != NULL; f = f->next) {
                if (f->name.ptr == NULL || f->name.len == 0u || f->loc.line == 0u) { continue; }
                if (idx_is_system_file(f->loc.filename, sys_dirs, sys_dir_count)) { continue; }
                tu_add_sym(tu, f->name.ptr, otag, f->loc, LSP_SK_FIELD, true, false);
                tu_add_ref(tu, f->name.ptr, otag, f->loc, LSP_SK_FIELD, true);
            }
        }
    }

    /* 2. Extract enum constants */
    for (const ZeusEnumConstDecl *ed = prog->enum_decls; ed != NULL; ed = ed->next) {
        if (ed->name.ptr == NULL || ed->loc.line == 0u) { continue; }
        if (idx_is_system_file(ed->loc.filename, sys_dirs, sys_dir_count)) { continue; }
        tu_add_sym(tu, ed->name.ptr, NULL, ed->loc, LSP_SK_ENUM_CONST, true, false);
        tu_add_ref(tu, ed->name.ptr, NULL, ed->loc, LSP_SK_ENUM_CONST, true);
        if (ttab != NULL) { tok_sym_put(ttab, ttab_cap, ed->name.ptr, LSP_SK_ENUM_CONST); }
    }

    /* 3. Extract globals & initializer references */
    AstWalkCtx wc;
    wc.tu = tu;
    wc.sys_dirs = sys_dirs;
    wc.sys_dir_count = sys_dir_count;
    for (const ZeusGlobal *g = prog->globals; g != NULL; g = g->next) {
        if (g->name.ptr == NULL || g->loc.line == 0u) { continue; }
        bool is_def = g->is_defined || !g->is_extern;
        if (is_def && g->decl_loc.line > 0u && g->decl_loc.filename != NULL &&
            (g->decl_loc.line != g->loc.line || g->decl_loc.filename != g->loc.filename) &&
            !idx_is_system_file(g->decl_loc.filename, sys_dirs, sys_dir_count)) {
            tu_add_sym(tu, g->name.ptr, NULL, g->decl_loc, LSP_SK_GLOBAL, false, g->is_static);
            tu_add_ref(tu, g->name.ptr, NULL, g->decl_loc, LSP_SK_GLOBAL, false);
        }
        if (idx_is_system_file(g->loc.filename, sys_dirs, sys_dir_count)) { continue; }
        tu_add_sym(tu, g->name.ptr, NULL, g->loc, LSP_SK_GLOBAL, is_def, g->is_static);
        tu_add_ref(tu, g->name.ptr, NULL, g->loc, LSP_SK_GLOBAL, is_def);
        if (g->init != NULL) { walk_init_refs(&wc, g->init, 0u); }
    }

    /* 4. Extract functions & body references */
    for (const ZeusFunc *fn = prog->funcs; fn != NULL; fn = fn->next) {
        if (fn->name.ptr == NULL || fn->loc.line == 0u) { continue; }
        if (fn->is_defined && fn->decl_loc.line > 0u && fn->decl_loc.filename != NULL &&
            (fn->decl_loc.line != fn->loc.line || fn->decl_loc.filename != fn->loc.filename) &&
            !idx_is_system_file(fn->decl_loc.filename, sys_dirs, sys_dir_count)) {
            tu_add_sym(tu, fn->name.ptr, NULL, fn->decl_loc, LSP_SK_FUNC, false, fn->is_static);
            tu_add_ref(tu, fn->name.ptr, NULL, fn->decl_loc, LSP_SK_FUNC, false);
        }
        if (idx_is_system_file(fn->loc.filename, sys_dirs, sys_dir_count)) { continue; }
        tu_add_sym(tu, fn->name.ptr, NULL, fn->loc, LSP_SK_FUNC, fn->is_defined, fn->is_static);
        tu_add_ref(tu, fn->name.ptr, NULL, fn->loc, LSP_SK_FUNC, fn->is_defined);
        if (fn->is_defined && fn->body != NULL) {
            walk_stmt_refs(&wc, fn->body, 0u);
        }
    }

    /* 5. Scan preprocessed tokens in non-system files for type & enum constant uses */
    if (toks != NULL && ttab != NULL) {
        for (size_t i = 0u; i < toks->count; i++) {
            const ZeusToken *t = &toks->data[i];
            if (t->kind != TOK_IDENT || t->text.ptr == NULL) { continue; }
            if (t->file_id >= toks->file_count) { continue; }
            const char *fname = toks->files[t->file_id];
            if (idx_is_system_file(fname, sys_dirs, sys_dir_count)) { continue; }
            LspSymKind rk = LSP_SK_TYPEDEF;
            if (tok_sym_find(ttab, ttab_cap, t->text.ptr, &rk)) {
                ZeusSourceLoc tloc = {
                    fname,
                    t->line_col >> 10,
                    t->line_col & 0x3ffu,
                    (uint32_t)t->text.len,
                    0u
                };
                if (tloc.line > 0u) {
                    tu_add_ref(tu, t->text.ptr, NULL, tloc, rk, false);
                }
            }
        }
    }
    free(ttab);

    if (slot < idx->tu_count) {
        tu_slice_free(idx->tus[slot]);
        idx->tus[slot] = tu;
    } else {
        if (idx->tu_count >= idx->tu_cap) {
            size_t nc = idx->tu_cap != 0u ? (idx->tu_cap * 2u) : 32u;
            LspTuSlice **nt = (LspTuSlice **)zeus_realloc_array(idx->tus, nc, sizeof(LspTuSlice *));
            if (nt == NULL) { tu_slice_free(tu); return; }
            idx->tus = nt;
            idx->tu_cap = nc;
        }
        idx->tus[idx->tu_count++] = tu;
    }
    idx->dirty = true;
}

void lsp_index_remove_tu(LspWorkspaceIndex *idx, const char *tu_path) {
    if (idx == NULL || tu_path == NULL) { return; }
    for (size_t i = 0u; i < idx->tu_count; i++) {
        if (strcmp(idx->tus[i]->tu_path, tu_path) == 0) {
            tu_slice_free(idx->tus[i]);
            idx->tus[i] = idx->tus[--idx->tu_count];
            idx->dirty = true;
            return;
        }
    }
}

bool lsp_index_tu_is_fresh(const LspWorkspaceIndex *idx, const char *tu_path) {
    if (idx == NULL || tu_path == NULL) { return false; }
    for (size_t i = 0u; i < idx->tu_count; i++) {
        const LspTuSlice *tu = idx->tus[i];
        if (strcmp(tu->tu_path, tu_path) == 0) {
            int64_t msec = 0, mnsec = 0, msz = 0;
            if (!idx_stat_file(tu_path, &msec, &mnsec, &msz, NULL)) { return false; }
            return tu->mtime_sec == msec && tu->mtime_nsec == mnsec && tu->file_size == msz;
        }
    }
    return false;
}

static int cmp_sym_by_name(const void *a, const void *b) {
    const LspIndexSym *sa = (const LspIndexSym *)a;
    const LspIndexSym *sb = (const LspIndexSym *)b;
    int c = strcmp(sa->name, sb->name);
    if (c != 0) { return c; }
    if (sa->is_definition != sb->is_definition) { return sa->is_definition ? -1 : 1; }
    c = strcmp(sa->fs_path, sb->fs_path);
    if (c != 0) { return c; }
    return (sa->line < sb->line) ? -1 : (sa->line > sb->line ? 1 : 0);
}

static int cmp_ref_by_name(const void *a, const void *b) {
    const LspIndexRef *ra = (const LspIndexRef *)a;
    const LspIndexRef *rb = (const LspIndexRef *)b;
    int c = strcmp(ra->name, rb->name);
    if (c != 0) { return c; }
    c = strcmp(ra->fs_path, rb->fs_path);
    if (c != 0) { return c; }
    if (ra->line != rb->line) { return ra->line < rb->line ? -1 : 1; }
    return (ra->col < rb->col) ? -1 : (ra->col > rb->col ? 1 : 0);
}

static void lsp_index_ensure_built(LspWorkspaceIndex *idx) {
    if (idx == NULL || !idx->dirty) { return; }
    idx->dirty = false;

    free(idx->flat_syms);
    free(idx->sym_buckets);
    free(idx->flat_refs);
    free(idx->ref_buckets);
    idx->flat_syms = NULL;
    idx->sym_buckets = NULL;
    idx->flat_refs = NULL;
    idx->ref_buckets = NULL;
    idx->flat_sym_count = 0u;
    idx->sym_bucket_cap = 0u;
    idx->flat_ref_count = 0u;
    idx->ref_bucket_cap = 0u;

    size_t total_s = 0u, total_r = 0u;
    for (size_t i = 0u; i < idx->tu_count; i++) {
        total_s += idx->tus[i]->sym_count;
        total_r += idx->tus[i]->ref_count;
    }

    if (total_s > 0u) {
        idx->flat_syms = (LspIndexSym *)malloc(total_s * sizeof(LspIndexSym));
        if (idx->flat_syms != NULL) {
            size_t k = 0u;
            for (size_t i = 0u; i < idx->tu_count; i++) {
                if (idx->tus[i]->sym_count > 0u) {
                    memcpy(idx->flat_syms + k, idx->tus[i]->syms,
                           idx->tus[i]->sym_count * sizeof(LspIndexSym));
                    k += idx->tus[i]->sym_count;
                }
            }
            idx->flat_sym_count = k;
            qsort(idx->flat_syms, k, sizeof(LspIndexSym), cmp_sym_by_name);

            /* Count unique names */
            size_t uniq = 0u;
            for (size_t i = 0u; i < k; ) {
                uniq++;
                const char *nm = idx->flat_syms[i].name;
                i++;
                while (i < k && strcmp(idx->flat_syms[i].name, nm) == 0) { i++; }
            }
            size_t bcap = 64u;
            while (bcap < uniq * 2u + 8u) { bcap *= 2u; }
            idx->sym_buckets = (LspNameBucket *)calloc(bcap, sizeof(LspNameBucket));
            if (idx->sym_buckets != NULL) {
                idx->sym_bucket_cap = bcap;
                size_t mask = bcap - 1u;
                for (size_t i = 0u; i < k; ) {
                    size_t start = i;
                    const char *nm = idx->flat_syms[i].name;
                    i++;
                    while (i < k && strcmp(idx->flat_syms[i].name, nm) == 0) { i++; }
                    uint32_t h = idx_fnv1a(nm);
                    size_t s = (size_t)h & mask;
                    while (idx->sym_buckets[s].name != NULL) { s = (s + 1u) & mask; }
                    idx->sym_buckets[s].name = nm;
                    idx->sym_buckets[s].hash = h;
                    idx->sym_buckets[s].first_idx = (uint32_t)start;
                    idx->sym_buckets[s].count = (uint32_t)(i - start);
                }
            }
        }
    }

    if (total_r > 0u) {
        idx->flat_refs = (LspIndexRef *)malloc(total_r * sizeof(LspIndexRef));
        if (idx->flat_refs != NULL) {
            size_t k = 0u;
            for (size_t i = 0u; i < idx->tu_count; i++) {
                if (idx->tus[i]->ref_count > 0u) {
                    memcpy(idx->flat_refs + k, idx->tus[i]->refs,
                           idx->tus[i]->ref_count * sizeof(LspIndexRef));
                    k += idx->tus[i]->ref_count;
                }
            }
            idx->flat_ref_count = k;
            qsort(idx->flat_refs, k, sizeof(LspIndexRef), cmp_ref_by_name);

            size_t uniq = 0u;
            for (size_t i = 0u; i < k; ) {
                uniq++;
                const char *nm = idx->flat_refs[i].name;
                i++;
                while (i < k && strcmp(idx->flat_refs[i].name, nm) == 0) { i++; }
            }
            size_t bcap = 64u;
            while (bcap < uniq * 2u + 8u) { bcap *= 2u; }
            idx->ref_buckets = (LspNameBucket *)calloc(bcap, sizeof(LspNameBucket));
            if (idx->ref_buckets != NULL) {
                idx->ref_bucket_cap = bcap;
                size_t mask = bcap - 1u;
                for (size_t i = 0u; i < k; ) {
                    size_t start = i;
                    const char *nm = idx->flat_refs[i].name;
                    i++;
                    while (i < k && strcmp(idx->flat_refs[i].name, nm) == 0) { i++; }
                    uint32_t h = idx_fnv1a(nm);
                    size_t s = (size_t)h & mask;
                    while (idx->ref_buckets[s].name != NULL) { s = (s + 1u) & mask; }
                    idx->ref_buckets[s].name = nm;
                    idx->ref_buckets[s].hash = h;
                    idx->ref_buckets[s].first_idx = (uint32_t)start;
                    idx->ref_buckets[s].count = (uint32_t)(i - start);
                }
            }
        }
    }
}

static const LspNameBucket *find_bucket(const LspNameBucket *tab, size_t cap, const char *name) {
    if (tab == NULL || cap == 0u || name == NULL || name[0] == '\0') { return NULL; }
    uint32_t h = idx_fnv1a(name);
    size_t mask = cap - 1u;
    size_t s = (size_t)h & mask;
    for (;;) {
        if (tab[s].name == NULL) { return NULL; }
        if (tab[s].hash == h && strcmp(tab[s].name, name) == 0) {
            return &tab[s];
        }
        s = (s + 1u) & mask;
    }
}

bool lsp_index_find_def(LspWorkspaceIndex *idx, const char *name, const char *owner_tag,
                        LspSymKind prefer_kind, bool prefer_definition, LspIndexLoc *out_loc) {
    if (idx == NULL || name == NULL || out_loc == NULL) { return false; }
    lsp_index_ensure_built(idx);
    const LspNameBucket *b = find_bucket(idx->sym_buckets, idx->sym_bucket_cap, name);
    if (b == NULL) { return false; }

    const LspIndexSym *best = NULL;
    int best_score = -1;
    for (uint32_t i = 0u; i < b->count; i++) {
        const LspIndexSym *s = &idx->flat_syms[b->first_idx + i];
        if (owner_tag != NULL && owner_tag[0] != '\0') {
            if (s->owner_tag == NULL || strcmp(s->owner_tag, owner_tag) != 0) { continue; }
        }
        int sc = 0;
        if (prefer_kind != 0 && s->kind == prefer_kind) { sc += 4; }
        if (prefer_definition ? s->is_definition : !s->is_definition) { sc += 8; }
        if (!s->is_static) { sc += 1; }
        if (sc > best_score) {
            best_score = sc;
            best = s;
        }
    }
    if (best == NULL) { return false; }
    out_loc->fs_path = best->fs_path;
    out_loc->line = best->line;
    out_loc->col = best->col;
    out_loc->len = best->len;
    out_loc->is_def = best->is_definition;
    return true;
}

size_t lsp_index_find_refs(LspWorkspaceIndex *idx, const char *name, const char *owner_tag,
                           LspSymKind kind, const char *only_tu_path, bool include_decl,
                           LspIndexLoc *out_locs, size_t max_locs) {
    if (idx == NULL || name == NULL || out_locs == NULL || max_locs == 0u) { return 0u; }
    lsp_index_ensure_built(idx);
    const LspNameBucket *b = find_bucket(idx->ref_buckets, idx->ref_bucket_cap, name);
    if (b == NULL) { return 0u; }

    uint32_t only_tu_id = 0u;
    if (only_tu_path != NULL && only_tu_path[0] != '\0') {
        for (size_t i = 0u; i < idx->tu_count; i++) {
            if (strcmp(idx->tus[i]->tu_path, only_tu_path) == 0) {
                only_tu_id = idx->tus[i]->tu_id;
                break;
            }
        }
    }

    size_t n = 0u;
    for (uint32_t i = 0u; i < b->count && n < max_locs; i++) {
        const LspIndexRef *r = &idx->flat_refs[b->first_idx + i];
        if (!include_decl && r->is_def) { continue; }
        if (only_tu_id != 0u && r->tu_id != only_tu_id) { continue; }
        if (kind != 0 && r->kind != kind) {
            /* Allow typedef/struct/union/enum interchangeable tag matching */
            bool both_ty = (kind >= LSP_SK_STRUCT && kind <= LSP_SK_TYPEDEF) &&
                           (r->kind >= LSP_SK_STRUCT && r->kind <= LSP_SK_TYPEDEF);
            if (!both_ty) { continue; }
        }
        if (owner_tag != NULL && owner_tag[0] != '\0' && kind == LSP_SK_FIELD) {
            if (r->owner_tag != NULL && strcmp(r->owner_tag, owner_tag) != 0) { continue; }
        }
        /* Deduplicate identical (fs_path, line, col) from shared headers included by multiple TUs */
        bool dup = false;
        for (size_t j = n; j > 0u; j--) {
            const LspIndexLoc *prev = &out_locs[j - 1u];
            if (prev->line == r->line && prev->col == r->col &&
                strcmp(prev->fs_path, r->fs_path) == 0) {
                dup = true;
                break;
            }
            if (strcmp(prev->fs_path, r->fs_path) != 0) { break; }
        }
        if (dup) { continue; }
        out_locs[n].fs_path = r->fs_path;
        out_locs[n].line = r->line;
        out_locs[n].col = r->col;
        out_locs[n].len = r->len;
        out_locs[n].is_def = r->is_def;
        n++;
    }
    return n;
}

static bool ci_contains(const char *hay, const char *needle) {
    if (needle == NULL || needle[0] == '\0') { return true; }
    if (hay == NULL) { return false; }
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p != '\0'; p++) {
        size_t k = 0u;
        while (k < nlen && p[k] != '\0' &&
               tolower((unsigned char)p[k]) == tolower((unsigned char)needle[k])) {
            k++;
        }
        if (k == nlen) { return true; }
    }
    return false;
}

size_t lsp_index_search_symbols(LspWorkspaceIndex *idx, const char *query,
                                LspIndexSym *out_syms, size_t max_syms) {
    if (idx == NULL || out_syms == NULL || max_syms == 0u) { return 0u; }
    lsp_index_ensure_built(idx);
    size_t n = 0u;
    for (size_t i = 0u; i < idx->flat_sym_count && n < max_syms; i++) {
        const LspIndexSym *s = &idx->flat_syms[i];
        if (!ci_contains(s->name, query)) { continue; }
        /* Deduplicate identical (name, kind, fs_path, line) across TUs */
        bool dup = false;
        for (size_t j = n; j > 0u; j--) {
            const LspIndexSym *prev = &out_syms[j - 1u];
            if (prev->kind == s->kind && prev->line == s->line &&
                strcmp(prev->name, s->name) == 0 && strcmp(prev->fs_path, s->fs_path) == 0) {
                dup = true;
                break;
            }
            if (strcmp(prev->name, s->name) != 0) { break; }
        }
        if (dup) { continue; }
        /* Prefer definition over redundant extern declaration with same name+kind */
        if (!s->is_definition && i > 0u &&
            idx->flat_syms[i - 1u].is_definition &&
            idx->flat_syms[i - 1u].kind == s->kind &&
            strcmp(idx->flat_syms[i - 1u].name, s->name) == 0) {
            continue;
        }
        out_syms[n++] = *s;
    }
    return n;
}

/* =========================================================================
 * Recursive .c File Discovery (Fallback when no compile_commands.json)
 * ========================================================================= */

static bool skip_dir_name(const char *name) {
    return name[0] == '.' ||
           strcmp(name, "build") == 0 ||
           strcmp(name, "node_modules") == 0 ||
           strcmp(name, "target") == 0 ||
           strcmp(name, "third_party") == 0;
}

static void discover_walk(const char *dir, char ***arr, size_t *cnt, size_t *cap,
                          size_t max_files, uint32_t depth) {
    if (depth > 8u || *cnt >= max_files) { return; }
#if defined(_WIN32)
    char pat[1024];
    (void)snprintf(pat, sizeof(pat), "%s\\*", dir);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) { return; }
    do {
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) { continue; }
        char full[1024];
        (void)snprintf(full, sizeof(full), "%s\\%s", dir, fd.cFileName);
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            if (!skip_dir_name(fd.cFileName)) {
                discover_walk(full, arr, cnt, cap, max_files, depth + 1u);
            }
        } else {
            size_t fl = strlen(fd.cFileName);
            if (fl > 2u && strcmp(fd.cFileName + fl - 2u, ".c") == 0 && *cnt < max_files) {
                if (*cnt >= *cap) {
                    size_t nc = *cap != 0u ? (*cap * 2u) : 32u;
                    char **na = (char **)zeus_realloc_array(*arr, nc, sizeof(char *));
                    if (na == NULL) { break; }
                    *arr = na;
                    *cap = nc;
                }
                (*arr)[(*cnt)++] = idx_strdup(full);
            }
        }
    } while (*cnt < max_files && FindNextFileA(h, &fd));
    FindClose(h);
#else
    DIR *dp = opendir(dir);
    if (dp == NULL) { return; }
    struct dirent *de;
    while (*cnt < max_files && (de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) { continue; }
        char full[1024];
        (void)snprintf(full, sizeof(full), "%s/%s", dir, de->d_name);
        struct stat st;
        if (stat(full, &st) != 0) { continue; }
        if (S_ISDIR(st.st_mode)) {
            if (!skip_dir_name(de->d_name)) {
                discover_walk(full, arr, cnt, cap, max_files, depth + 1u);
            }
        } else if (S_ISREG(st.st_mode)) {
            size_t fl = strlen(de->d_name);
            if (fl > 2u && strcmp(de->d_name + fl - 2u, ".c") == 0) {
                if (*cnt >= *cap) {
                    size_t nc = *cap != 0u ? (*cap * 2u) : 32u;
                    char **na = (char **)zeus_realloc_array(*arr, nc, sizeof(char *));
                    if (na == NULL) { break; }
                    *arr = na;
                    *cap = nc;
                }
                (*arr)[(*cnt)++] = idx_strdup(full);
            }
        }
    }
    closedir(dp);
#endif
}

size_t lsp_index_discover_c_files(const char *root_dir, char ***out_paths, size_t max_files) {
    *out_paths = NULL;
    if (root_dir == NULL || root_dir[0] == '\0' || max_files == 0u) { return 0u; }
    size_t cnt = 0u, cap = 0u;
    discover_walk(root_dir, out_paths, &cnt, &cap, max_files, 0u);
    return cnt;
}

/* =========================================================================
 * Local Variable / Parameter Reference Collection (Exact Single-Function AST)
 * ========================================================================= */

typedef struct LocalRefCtx {
    const ZeusVar *target;
    uint32_t name_len;
    LspIndexLoc *out;
    size_t count;
    size_t max;
} LocalRefCtx;

static void local_push(LocalRefCtx *lc, ZeusSourceLoc loc, bool is_def) {
    if (lc->count >= lc->max || loc.filename == NULL || loc.line == 0u) { return; }
    uint32_t col = loc.col > 0u ? loc.col : 1u;
    for (size_t i = 0u; i < lc->count; i++) {
        if (lc->out[i].line == loc.line && lc->out[i].col == col &&
            strcmp(lc->out[i].fs_path, loc.filename) == 0) {
            return;
        }
    }
    lc->out[lc->count].fs_path = loc.filename;
    lc->out[lc->count].line = loc.line;
    lc->out[lc->count].col = col;
    lc->out[lc->count].len = lc->name_len;
    lc->out[lc->count].is_def = is_def;
    lc->count++;
}

static void walk_local_stmt(LocalRefCtx *lc, const ZeusStmt *st, uint32_t depth);
static void walk_local_init(LocalRefCtx *lc, const ZeusInit *in, uint32_t depth);

static void walk_local_expr(LocalRefCtx *lc, const ZeusExpr *e, uint32_t depth) {
    if (e == NULL || depth > 128u || lc->count >= lc->max) { return; }
    switch (e->kind) {
        case EXPR_VAR:
            if (e->var == lc->target) {
                local_push(lc, e->loc, false);
            }
            break;
        case EXPR_UNARY:
        case EXPR_POST_INC:
        case EXPR_POST_DEC:
            walk_local_expr(lc, e->unary.operand, depth + 1u);
            break;
        case EXPR_BINARY:
            walk_local_expr(lc, e->binary.lhs, depth + 1u);
            walk_local_expr(lc, e->binary.rhs, depth + 1u);
            break;
        case EXPR_ASSIGN:
            walk_local_expr(lc, e->assign.lhs, depth + 1u);
            walk_local_expr(lc, e->assign.rhs, depth + 1u);
            break;
        case EXPR_TERNARY:
            walk_local_expr(lc, e->ternary.cond, depth + 1u);
            walk_local_expr(lc, e->ternary.then_expr, depth + 1u);
            walk_local_expr(lc, e->ternary.else_expr, depth + 1u);
            break;
        case EXPR_CALL:
            walk_local_expr(lc, e->call.callee, depth + 1u);
            for (uint32_t i = 0u; i < e->call.arg_count; i++) {
                walk_local_expr(lc, e->call.args[i], depth + 1u);
            }
            break;
        case EXPR_CAST:
            walk_local_expr(lc, e->cast.operand, depth + 1u);
            break;
        case EXPR_COMMA:
            walk_local_expr(lc, e->comma.lhs, depth + 1u);
            walk_local_expr(lc, e->comma.rhs, depth + 1u);
            break;
        case EXPR_MEMBER:
            walk_local_expr(lc, e->member.base, depth + 1u);
            break;
        case EXPR_COMPOUND_LIT:
            walk_local_init(lc, e->compound_lit.init, depth + 1u);
            break;
        case EXPR_VA_ARG:
            walk_local_expr(lc, e->va_arg_expr.ap, depth + 1u);
            break;
        case EXPR_SAFEC_TAKE:
            walk_local_expr(lc, e->safec_take.lval, depth + 1u);
            break;
        case EXPR_SAFEC_INTRINSIC:
            walk_local_expr(lc, e->safec_intr.arg0, depth + 1u);
            walk_local_expr(lc, e->safec_intr.arg1, depth + 1u);
            walk_local_expr(lc, e->safec_intr.arg2, depth + 1u);
            break;
        case EXPR_STMT_EXPR:
            walk_local_stmt(lc, e->stmt_expr.block, depth + 1u);
            walk_local_expr(lc, e->stmt_expr.result, depth + 1u);
            break;
        default:
            break;
    }
}

static void walk_local_init(LocalRefCtx *lc, const ZeusInit *in, uint32_t depth) {
    if (in == NULL || depth > 64u || lc->count >= lc->max) { return; }
    if (in->kind == INIT_EXPR) {
        walk_local_expr(lc, in->expr, depth + 1u);
    } else if (in->kind == INIT_LIST) {
        for (const ZeusInitItem *it = in->items; it != NULL; it = it->next) {
            walk_local_init(lc, it->value, depth + 1u);
        }
    }
}

static void walk_local_stmt(LocalRefCtx *lc, const ZeusStmt *st, uint32_t depth) {
    if (st == NULL || depth > 128u || lc->count >= lc->max) { return; }
    switch (st->kind) {
        case STMT_BLOCK:
            for (const ZeusStmt *c = st->block.first; c != NULL; c = c->next) {
                walk_local_stmt(lc, c, depth + 1u);
            }
            break;
        case STMT_EXPR:
            walk_local_expr(lc, st->expr, depth + 1u);
            break;
        case STMT_VAR_DECL:
            walk_local_init(lc, st->var_decl.init, depth + 1u);
            break;
        case STMT_RETURN:
            walk_local_expr(lc, st->ret.value, depth + 1u);
            break;
        case STMT_IF:
            walk_local_expr(lc, st->if_stmt.cond, depth + 1u);
            walk_local_stmt(lc, st->if_stmt.then_stmt, depth + 1u);
            walk_local_stmt(lc, st->if_stmt.else_stmt, depth + 1u);
            break;
        case STMT_WHILE:
            walk_local_expr(lc, st->loop.cond, depth + 1u);
            walk_local_stmt(lc, st->loop.body, depth + 1u);
            break;
        case STMT_DO_WHILE:
            walk_local_stmt(lc, st->loop.body, depth + 1u);
            walk_local_expr(lc, st->loop.cond, depth + 1u);
            break;
        case STMT_FOR:
            walk_local_stmt(lc, st->for_stmt.init, depth + 1u);
            walk_local_expr(lc, st->for_stmt.cond, depth + 1u);
            walk_local_expr(lc, st->for_stmt.post, depth + 1u);
            walk_local_stmt(lc, st->for_stmt.body, depth + 1u);
            break;
        case STMT_SWITCH:
            walk_local_expr(lc, st->switch_stmt.cond, depth + 1u);
            walk_local_stmt(lc, st->switch_stmt.body, depth + 1u);
            break;
        case STMT_CASE:
        case STMT_DEFAULT:
            walk_local_stmt(lc, st->case_stmt.body, depth + 1u);
            break;
        case STMT_LABEL:
            walk_local_stmt(lc, st->label_stmt.body, depth + 1u);
            break;
        case STMT_GOTO_EXPR:
            walk_local_expr(lc, st->goto_expr.target, depth + 1u);
            break;
        default:
            break;
    }
}

size_t lsp_collect_local_refs(const ZeusFunc *fn, const ZeusVar *target, bool include_decl,
                              LspIndexLoc *out_locs, size_t max_locs) {
    if (fn == NULL || target == NULL || target->name.ptr == NULL ||
        out_locs == NULL || max_locs == 0u) {
        return 0u;
    }
    LocalRefCtx lc;
    lc.target = target;
    lc.name_len = (uint32_t)target->name.len;
    lc.out = out_locs;
    lc.count = 0u;
    lc.max = max_locs;
    if (include_decl) {
        local_push(&lc, target->loc, true);
    }
    if (fn->body != NULL) {
        walk_local_stmt(&lc, fn->body, 0u);
    }
    return lc.count;
}
