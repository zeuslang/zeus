#include "lsp/lsp_server.h"

#include "core/arena.h"
#include "core/buf.h"
#include "core/diag.h"
#include "core/intern.h"
#include "core/zeus_core.h"
#include "core/target.h"
#include "frontend/ast.h"
#include "frontend/cpp.h"
#include "frontend/lexer.h"
#include "frontend/parser.h"
#include "lsp/lsp_index.h"
#include "lsp/lsp_json.h"
#include "repl/repl_internal.h"
#include "safec/sc_internal.h"

#include <ctype.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#else
#include <dirent.h>
#endif

/* =========================================================================
 * Utility Helpers
 * ========================================================================= */

static char *lsp_strdup(const char *s) {
    if (s == NULL) { return NULL; }
    size_t n = strlen(s);
    char *p = (char *)malloc(n + 1u);
    if (p != NULL) { memcpy(p, s, n + 1u); }
    return p;
}

static char *lsp_strndup(const char *s, size_t n) {
    char *p = (char *)malloc(n + 1u);
    if (p != NULL) {
        if (n > 0u && s != NULL) { memcpy(p, s, n); }
        p[n] = '\0';
    }
    return p;
}

static bool lsp_file_exists(const char *path) {
    if (path == NULL || path[0] == '\0') { return false; }
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) { return false; }
    fclose(fp);
    return true;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') { return c - '0'; }
    if (c >= 'a' && c <= 'f') { return c - 'a' + 10; }
    if (c >= 'A' && c <= 'F') { return c - 'A' + 10; }
    return -1;
}

static char *uri_to_fs_path(const char *uri) {
    if (uri == NULL) { return NULL; }
    const char *p = uri;
    if (strncmp(p, "file://", 7u) == 0) {
        p += 7u;
        if (strncmp(p, "localhost/", 10u) == 0) { p += 9u; }
#if defined(_WIN32)
        if (p[0] == '/' && isalpha((unsigned char)p[1]) &&
            (p[2] == ':' || (p[2] == '%' && p[3] == '3' && (p[4] == 'A' || p[4] == 'a')))) {
            p++;
        }
#endif
    }
    ZeusBuf b;
    zeus_buf_init(&b);
    while (*p != '\0') {
        if (*p == '%' && p[1] != '\0' && p[2] != '\0') {
            int hi = hex_nibble(p[1]);
            int lo = hex_nibble(p[2]);
            if (hi >= 0 && lo >= 0) {
                uint8_t dec = (uint8_t)((hi << 4) | lo);
                if (dec == 0u) {
                    /* Reject %00 NUL injection in file URIs */
                    zeus_buf_free(&b);
                    return NULL;
                }
                if (!zeus_buf_push_u8(&b, dec)) { zeus_buf_free(&b); return NULL; }
                p += 3u;
                continue;
            }
        }
        if (!zeus_buf_push_u8(&b, (uint8_t)*p++)) { zeus_buf_free(&b); return NULL; }
    }
    if (!zeus_buf_push_u8(&b, '\0')) { zeus_buf_free(&b); return NULL; }
    char *res = lsp_strdup((const char *)b.data);
    zeus_buf_free(&b);
    return res;
}

static void fs_path_to_uri(const char *path, ZeusBuf *out) {
    if (path == NULL || path[0] == '\0') {
        (void)zeus_buf_push_str(out, "file:///");
        return;
    }
    if (strncmp(path, "file://", 7u) == 0) {
        (void)zeus_buf_push_str(out, path);
        return;
    }
    (void)zeus_buf_push_str(out, "file://");
    if (path[0] != '/') {
        (void)zeus_buf_push_u8(out, '/');
    }
    for (const unsigned char *p = (const unsigned char *)path; *p != '\0'; p++) {
        unsigned char c = *p;
        if (c == '\\') {
            (void)zeus_buf_push_u8(out, '/');
        } else if (isalnum(c) || c == '/' || c == '.' || c == '-' || c == '_' || c == '~' || c == ':') {
            (void)zeus_buf_push_u8(out, c);
        } else {
            char enc[4];
            (void)snprintf(enc, sizeof(enc), "%%%02X", (unsigned)c);
            (void)zeus_buf_push_str(out, enc);
        }
    }
}

static char *path_dirname(const char *path) {
    if (path == NULL) { return NULL; }
    const char *slash = strrchr(path, '/');
    const char *bslash = strrchr(path, '\\');
    const char *sep = slash;
    if (bslash != NULL && (sep == NULL || bslash > sep)) { sep = bslash; }
    if (sep == NULL) { return lsp_strdup("."); }
    if (sep == path) { return lsp_strdup("/"); }
    return lsp_strndup(path, (size_t)(sep - path));
}

static const char *path_basename(const char *path) {
    if (path == NULL) { return ""; }
    const char *slash = strrchr(path, '/');
    const char *bslash = strrchr(path, '\\');
    const char *sep = slash;
    if (bslash != NULL && (sep == NULL || bslash > sep)) { sep = bslash; }
    return sep != NULL ? (sep + 1) : path;
}

static bool paths_match_doc(const char *a, const char *b) {
    if (a == NULL || b == NULL) { return false; }
    if (strcmp(a, b) == 0) { return true; }
    size_t la = strlen(a), lb = strlen(b);
    if (la > lb && (a[la - lb - 1u] == '/' || a[la - lb - 1u] == '\\') &&
        strcmp(a + (la - lb), b) == 0) {
        return true;
    }
    if (lb > la && (b[lb - la - 1u] == '/' || b[lb - la - 1u] == '\\') &&
        strcmp(b + (lb - la), a) == 0) {
        return true;
    }
    /* Only fall back to basename if at least one path is bare (has no directory separator) */
    bool a_has_dir = (strchr(a, '/') != NULL || strchr(a, '\\') != NULL);
    bool b_has_dir = (strchr(b, '/') != NULL || strchr(b, '\\') != NULL);
    if (!a_has_dir || !b_has_dir) {
        return strcmp(path_basename(a), path_basename(b)) == 0;
    }
    return false;
}

static bool is_ident_start(char c) {
    return isalpha((unsigned char)c) || c == '_';
}

static bool is_ident_char(char c) {
    return isalnum((unsigned char)c) || c == '_';
}

/* =========================================================================
 * LSP State & Compile Commands
 * ========================================================================= */

typedef struct LspDefine {
    char *name;
    char *value; /* NULL = -U */
} LspDefine;

typedef struct LspCompileCmd {
    char *file;
    char *directory;
    char **inc_dirs;
    size_t inc_count;
    char **sys_dirs;
    size_t sys_count;
    LspDefine *defs;
    size_t def_count;
    bool c23_mode;
    bool has_c23_flag;
    uint32_t safec_flags;
    bool has_safec_flag;
    ZeusSafeCBoundsMode safec_bounds;
} LspCompileCmd;

typedef struct LspDoc {
    char *uri;
    char *fs_path;
    char *text;
    size_t len;
    int64_t version;

    bool parsed;
    ZeusArena arena;
    ZeusInterner interner;
    ZeusDiagList diags;
    ZeusProgram prog;

    char **deps;
    size_t dep_count;
    size_t dep_cap;
} LspDoc;

typedef struct LspServer {
    const ZeusTarget *target;
    bool c23_mode;
    uint32_t safec_flags;
    ZeusSafeCBoundsMode safec_bounds;

    char **inc_dirs;
    size_t inc_count;
    size_t inc_cap;

    char **sys_dirs;
    size_t sys_count;
    size_t sys_cap;

    LspDefine *defs;
    size_t def_count;
    size_t def_cap;

    LspCompileCmd *ccmds;
    size_t ccmd_count;

    LspDoc **docs;
    size_t doc_count;
    size_t doc_cap;

    LspFileCache file_cache;
    LspWorkspaceIndex index;
    char *root_path;
    bool workspace_indexed;
    bool has_explicit_cc;

    bool shutdown_requested;
    bool should_exit;
} LspServer;

static void lsp_add_str(char ***arr, size_t *cnt, size_t *cap, const char *s) {
    if (s == NULL || s[0] == '\0') { return; }
    if (*cnt >= *cap) {
        size_t nc = *cap != 0u ? (*cap * 2u) : 8u;
        char **na = (char **)zeus_realloc_array(*arr, nc, sizeof(char *));
        if (na == NULL) { return; }
        *arr = na;
        *cap = nc;
    }
    (*arr)[(*cnt)++] = lsp_strdup(s);
}

static void lsp_add_def(LspDefine **arr, size_t *cnt, size_t *cap, const char *arg, bool is_undef) {
    if (arg == NULL || arg[0] == '\0') { return; }
    if (*cnt >= *cap) {
        size_t nc = *cap != 0u ? (*cap * 2u) : 8u;
        LspDefine *na = (LspDefine *)zeus_realloc_array(*arr, nc, sizeof(LspDefine));
        if (na == NULL) { return; }
        *arr = na;
        *cap = nc;
    }
    if (is_undef) {
        (*arr)[*cnt].name = lsp_strdup(arg);
        (*arr)[*cnt].value = NULL;
        (*cnt)++;
        return;
    }
    const char *eq = strchr(arg, '=');
    if (eq == NULL) {
        (*arr)[*cnt].name = lsp_strdup(arg);
        (*arr)[*cnt].value = lsp_strdup("1");
    } else {
        (*arr)[*cnt].name = lsp_strndup(arg, (size_t)(eq - arg));
        (*arr)[*cnt].value = lsp_strdup(eq + 1);
    }
    (*cnt)++;
}

static void lsp_add_default_sys_includes(LspServer *srv) {
#if defined(ZEUS_BUILTIN_INCLUDE_DIR)
    lsp_add_str(&srv->sys_dirs, &srv->sys_count, &srv->sys_cap, ZEUS_BUILTIN_INCLUDE_DIR);
#endif
    ZeusTargetKind tk = srv->target->kind;
    if (tk == ZEUS_TARGET_ARM64_DARWIN || tk == ZEUS_TARGET_X86_64_DARWIN) {
        const char *env_sdk = getenv("SDKROOT");
        if (env_sdk != NULL && env_sdk[0] != '\0') {
            char buf[1024];
            int n = snprintf(buf, sizeof(buf), "%s/usr/include", env_sdk);
            if (n > 0 && (size_t)n < sizeof(buf)) {
                lsp_add_str(&srv->sys_dirs, &srv->sys_count, &srv->sys_cap, buf);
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
            if (lsp_file_exists(probe)) {
                lsp_add_str(&srv->sys_dirs, &srv->sys_count, &srv->sys_cap, k_sdk[i]);
                break;
            }
        }
    } else if (tk == ZEUS_TARGET_ARM64_LINUX || tk == ZEUS_TARGET_X86_64_LINUX) {
        if (tk == ZEUS_TARGET_ARM64_LINUX) {
            lsp_add_str(&srv->sys_dirs, &srv->sys_count, &srv->sys_cap, "/usr/include/aarch64-linux-gnu");
        } else {
            lsp_add_str(&srv->sys_dirs, &srv->sys_count, &srv->sys_cap, "/usr/include/x86_64-linux-gnu");
        }
        lsp_add_str(&srv->sys_dirs, &srv->sys_count, &srv->sys_cap, "/usr/local/include");
        lsp_add_str(&srv->sys_dirs, &srv->sys_count, &srv->sys_cap, "/usr/include");
    } else if (tk == ZEUS_TARGET_ARM64_WINDOWS || tk == ZEUS_TARGET_X86_64_WINDOWS) {
        lsp_add_str(&srv->sys_dirs, &srv->sys_count, &srv->sys_cap, "C:/llvm-mingw/include");
        lsp_add_str(&srv->sys_dirs, &srv->sys_count, &srv->sys_cap,
                    tk == ZEUS_TARGET_ARM64_WINDOWS ? "C:/llvm-mingw/aarch64-w64-mingw32/include"
                                                   : "C:/llvm-mingw/x86_64-w64-mingw32/include");
    }
}

static void parse_ccmd_arg(LspCompileCmd *cc, size_t *inc_cap, size_t *sys_cap, size_t *def_cap,
                           const char *arg, const char *next_arg, bool *consumed_next) {
    *consumed_next = false;
    if (strcmp(arg, "-I") == 0 && next_arg != NULL) {
        lsp_add_str(&cc->inc_dirs, &cc->inc_count, inc_cap, next_arg);
        *consumed_next = true;
    } else if (strncmp(arg, "-I", 2u) == 0 && arg[2] != '\0') {
        lsp_add_str(&cc->inc_dirs, &cc->inc_count, inc_cap, arg + 2);
    } else if (strcmp(arg, "-isystem") == 0 && next_arg != NULL) {
        lsp_add_str(&cc->sys_dirs, &cc->sys_count, sys_cap, next_arg);
        *consumed_next = true;
    } else if (strcmp(arg, "-D") == 0 && next_arg != NULL) {
        lsp_add_def(&cc->defs, &cc->def_count, def_cap, next_arg, false);
        *consumed_next = true;
    } else if (strncmp(arg, "-D", 2u) == 0 && arg[2] != '\0') {
        lsp_add_def(&cc->defs, &cc->def_count, def_cap, arg + 2, false);
    } else if (strcmp(arg, "-U") == 0 && next_arg != NULL) {
        lsp_add_def(&cc->defs, &cc->def_count, def_cap, next_arg, true);
        *consumed_next = true;
    } else if (strncmp(arg, "-U", 2u) == 0 && arg[2] != '\0') {
        lsp_add_def(&cc->defs, &cc->def_count, def_cap, arg + 2, true);
    } else if (strcmp(arg, "-std=c23") == 0 || strcmp(arg, "-std=c2x") == 0) {
        cc->c23_mode = true;
        cc->has_c23_flag = true;
    } else if (strcmp(arg, "-fsafe-c") == 0) {
        cc->safec_flags |= ZEUS_SAFEC_ENABLE;
        cc->has_safec_flag = true;
    } else if (strcmp(arg, "-fsafe-c-bounds=proven") == 0) {
        cc->safec_flags |= ZEUS_SAFEC_ENABLE;
        cc->safec_bounds = ZEUS_SAFEC_BOUNDS_PROVEN;
        cc->has_safec_flag = true;
    } else if (strcmp(arg, "-fsafe-c-bounds=runtime") == 0) {
        cc->safec_flags |= ZEUS_SAFEC_ENABLE;
        cc->safec_bounds = ZEUS_SAFEC_BOUNDS_RUNTIME;
        cc->has_safec_flag = true;
    }
}

static void lsp_load_compile_commands(LspServer *srv, const char *path) {
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) { return; }
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return; }
    long fsz = ftell(fp);
    if (fsz <= 0 || fsz > 16L * 1024L * 1024L || fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return;
    }
    char *buf = (char *)malloc((size_t)fsz + 1u);
    if (buf == NULL) { fclose(fp); return; }
    size_t nr = fread(buf, 1u, (size_t)fsz, fp);
    fclose(fp);
    buf[nr] = '\0';

    ZeusArena ja;
    zeus_arena_init(&ja, 16u * 1024u);
    ZeusJsonVal *root = NULL;
    if (zeus_json_parse(&ja, buf, nr, &root) && root != NULL && root->kind == ZEUS_JSON_ARRAY) {
        size_t n = zeus_json_arr_len(root);
        srv->ccmds = (LspCompileCmd *)calloc(n > 0u ? n : 1u, sizeof(LspCompileCmd));
        if (srv->ccmds != NULL) {
            for (const ZeusJsonElem *el = root->arr.head; el != NULL; el = el->next) {
                const ZeusJsonVal *entry = el->val;
                if (entry == NULL || entry->kind != ZEUS_JSON_OBJECT) { continue; }
                const char *file = zeus_json_get_str(entry, "file");
                const char *dir = zeus_json_get_str(entry, "directory");
                if (file == NULL) { continue; }
                LspCompileCmd *cc = &srv->ccmds[srv->ccmd_count++];
                cc->file = lsp_strdup(file);
                cc->directory = dir != NULL ? lsp_strdup(dir) : NULL;
                size_t inc_cap = 0u, sys_cap = 0u, def_cap = 0u;

                const ZeusJsonVal *args = zeus_json_obj_get(entry, "arguments");
                if (args != NULL && args->kind == ZEUS_JSON_ARRAY) {
                    for (const ZeusJsonElem *ae = args->arr.head; ae != NULL; ae = ae->next) {
                        const ZeusJsonVal *av = ae->val;
                        const ZeusJsonVal *nv = (ae->next != NULL) ? ae->next->val : NULL;
                        if (av == NULL || av->kind != ZEUS_JSON_STR) { continue; }
                        const char *ns = (nv != NULL && nv->kind == ZEUS_JSON_STR) ? nv->str.ptr : NULL;
                        bool cons = false;
                        parse_ccmd_arg(cc, &inc_cap, &sys_cap, &def_cap, av->str.ptr, ns, &cons);
                        if (cons && ae->next != NULL) { ae = ae->next; }
                    }
                } else {
                    const char *cmd = zeus_json_get_str(entry, "command");
                    if (cmd != NULL) {
                        /* Split whitespace-separated tokens */
                        char **toks = NULL;
                        size_t tcnt = 0u, tcap = 0u;
                        const char *p = cmd;
                        while (*p != '\0') {
                            while (*p != '\0' && isspace((unsigned char)*p)) { p++; }
                            if (*p == '\0') { break; }
                            ZeusBuf tb;
                            zeus_buf_init(&tb);
                            char q = '\0';
                            while (*p != '\0') {
                                if (q != '\0') {
                                    if (*p == q) { q = '\0'; p++; }
                                    else { (void)zeus_buf_push_u8(&tb, (uint8_t)*p++); }
                                } else if (*p == '"' || *p == '\'') {
                                    q = *p++;
                                } else if (isspace((unsigned char)*p)) {
                                    break;
                                } else {
                                    (void)zeus_buf_push_u8(&tb, (uint8_t)*p++);
                                }
                            }
                            (void)zeus_buf_push_u8(&tb, '\0');
                            lsp_add_str(&toks, &tcnt, &tcap, (const char *)tb.data);
                            zeus_buf_free(&tb);
                        }
                        for (size_t ti = 0u; ti < tcnt; ti++) {
                            const char *ns = (ti + 1u < tcnt) ? toks[ti + 1u] : NULL;
                            bool cons = false;
                            parse_ccmd_arg(cc, &inc_cap, &sys_cap, &def_cap, toks[ti], ns, &cons);
                            if (cons) { ti++; }
                        }
                        for (size_t ti = 0u; ti < tcnt; ti++) { free(toks[ti]); }
                        free(toks);
                    }
                }
            }
        }
    }
    zeus_arena_free(&ja);
    free(buf);
}

static const LspCompileCmd *lsp_find_ccmd(const LspServer *srv, const char *fs_path) {
    if (srv == NULL || fs_path == NULL) { return NULL; }
    for (size_t i = 0u; i < srv->ccmd_count; i++) {
        if (srv->ccmds[i].file != NULL && strcmp(srv->ccmds[i].file, fs_path) == 0) {
            return &srv->ccmds[i];
        }
    }
    const char *base = path_basename(fs_path);
    for (size_t i = 0u; i < srv->ccmd_count; i++) {
        if (srv->ccmds[i].file != NULL && strcmp(path_basename(srv->ccmds[i].file), base) == 0) {
            return &srv->ccmds[i];
        }
    }
    return NULL;
}

static void lsp_doc_clear_deps(LspDoc *doc) {
    for (size_t i = 0u; i < doc->dep_count; i++) { free(doc->deps[i]); }
    free(doc->deps);
    doc->deps = NULL;
    doc->dep_count = 0u;
    doc->dep_cap = 0u;
}

static void lsp_doc_add_dep(LspDoc *doc, const char *path) {
    if (doc == NULL || path == NULL || path[0] == '\0') { return; }
    for (size_t i = 0u; i < doc->dep_count; i++) {
        if (strcmp(doc->deps[i], path) == 0) { return; }
    }
    lsp_add_str(&doc->deps, &doc->dep_count, &doc->dep_cap, path);
}

static bool lsp_doc_depends_on(const LspDoc *doc, const char *hdr_path) {
    if (doc == NULL || hdr_path == NULL) { return false; }
    for (size_t i = 0u; i < doc->dep_count; i++) {
        if (paths_match_doc(doc->deps[i], hdr_path)) { return true; }
    }
    return false;
}

static void lsp_doc_on_include_cb(const char *path, bool is_system, void *ud) {
    if (!is_system && path != NULL && ud != NULL) {
        lsp_doc_add_dep((LspDoc *)ud, path);
    }
}

/* Collapse redundant "/./" and "a/../" segments in a path for open-doc overlay matching */
static void normalize_path_buf(const char *in, char *out, size_t cap) {
    if (cap == 0u) { return; }
    out[0] = '\0';
    if (in == NULL || in[0] == '\0') { return; }
    const char *segs[128];
    size_t slens[128];
    size_t scnt = 0u;
    bool abs_path = (in[0] == '/' || in[0] == '\\');
    const char *p = in;
    while (*p != '\0') {
        while (*p == '/' || *p == '\\') { p++; }
        if (*p == '\0') { break; }
        const char *s = p;
        while (*p != '\0' && *p != '/' && *p != '\\') { p++; }
        size_t len = (size_t)(p - s);
        if (len == 1u && s[0] == '.') { continue; }
        if (len == 2u && s[0] == '.' && s[1] == '.') {
            if (scnt > 0u) { scnt--; }
            continue;
        }
        if (scnt < 128u) {
            segs[scnt] = s;
            slens[scnt] = len;
            scnt++;
        }
    }
    size_t pos = 0u;
    if (abs_path && pos + 1u < cap) { out[pos++] = '/'; }
    for (size_t i = 0u; i < scnt; i++) {
        if (i > 0u && pos + 1u < cap) { out[pos++] = '/'; }
        size_t cp = slens[i];
        if (pos + cp >= cap) { cp = (cap - 1u) - pos; }
        if (cp > 0u) { memcpy(out + pos, segs[i], cp); pos += cp; }
    }
    out[pos] = '\0';
}

static bool lsp_open_doc_overlay_cb(const char *path, const char **out_buf,
                                    size_t *out_len, void *ud) {
    const LspServer *srv = (const LspServer *)ud;
    if (srv == NULL || path == NULL) { return false; }
    char norm_q[1024];
    normalize_path_buf(path, norm_q, sizeof(norm_q));
    for (size_t i = 0u; i < srv->doc_count; i++) {
        const LspDoc *d = srv->docs[i];
        if (d == NULL || d->fs_path == NULL || d->text == NULL) { continue; }
        if (strcmp(d->fs_path, path) == 0) {
            *out_buf = d->text;
            *out_len = d->len;
            return true;
        }
        char norm_d[1024];
        normalize_path_buf(d->fs_path, norm_d, sizeof(norm_d));
        if (norm_q[0] != '\0' && strcmp(norm_d, norm_q) == 0) {
            *out_buf = d->text;
            *out_len = d->len;
            return true;
        }
    }
    return false;
}

static void lsp_doc_clear_analysis(LspDoc *doc) {
    lsp_doc_clear_deps(doc);
    if (doc->parsed) {
        zeus_diag_free(&doc->diags);
        zeus_interner_free(&doc->interner);
        zeus_arena_free(&doc->arena);
        memset(&doc->prog, 0, sizeof(doc->prog));
        doc->parsed = false;
    }
}

static void lsp_doc_free(LspDoc *doc) {
    if (doc == NULL) { return; }
    lsp_doc_clear_analysis(doc);
    free(doc->uri);
    free(doc->fs_path);
    free(doc->text);
    free(doc);
}

#define LSP_MAX_OPEN_DOCS 256u
#define LSP_MAX_TOTAL_DOC_BYTES (64u * 1024u * 1024u)

static LspDoc *lsp_find_doc(LspServer *srv, const char *uri) {
    if (uri == NULL) { return NULL; }
    for (size_t i = 0u; i < srv->doc_count; i++) {
        if (srv->docs[i]->uri != NULL && strcmp(srv->docs[i]->uri, uri) == 0) {
            return srv->docs[i];
        }
    }
    return NULL;
}

static LspDoc *lsp_upsert_doc(LspServer *srv, const char *uri, const char *text, size_t len, int64_t ver) {
    if (uri == NULL || text == NULL) { return NULL; }
    LspDoc *doc = lsp_find_doc(srv, uri);
    size_t total_bytes = 0u;
    for (size_t i = 0u; i < srv->doc_count; i++) {
        if (srv->docs[i] != doc) { total_bytes += srv->docs[i]->len; }
    }
    if (len > LSP_MAX_TOTAL_DOC_BYTES || total_bytes > LSP_MAX_TOTAL_DOC_BYTES - len) {
        return NULL;
    }
    char *new_text = lsp_strndup(text, len);
    if (new_text == NULL) { return NULL; }

    if (doc == NULL) {
        if (srv->doc_count >= LSP_MAX_OPEN_DOCS) {
            free(new_text);
            return NULL;
        }
        char *uri_copy = lsp_strdup(uri);
        char *fs_path = uri_to_fs_path(uri);
        if (uri_copy == NULL || fs_path == NULL) {
            free(new_text);
            free(uri_copy);
            free(fs_path);
            return NULL;
        }
        if (srv->doc_count >= srv->doc_cap) {
            size_t nc = srv->doc_cap != 0u ? (srv->doc_cap * 2u) : 8u;
            LspDoc **nd = (LspDoc **)zeus_realloc_array(srv->docs, nc, sizeof(LspDoc *));
            if (nd == NULL) {
                free(new_text);
                free(uri_copy);
                free(fs_path);
                return NULL;
            }
            srv->docs = nd;
            srv->doc_cap = nc;
        }
        doc = (LspDoc *)calloc(1u, sizeof(LspDoc));
        if (doc == NULL) {
            free(new_text);
            free(uri_copy);
            free(fs_path);
            return NULL;
        }
        doc->uri = uri_copy;
        doc->fs_path = fs_path;
        srv->docs[srv->doc_count++] = doc;
    }
    free(doc->text);
    doc->text = new_text;
    doc->len = len;
    doc->version = ver;
    return doc;
}

/* =========================================================================
 * Document Analysis (Preprocess + Parse + Safe C Check)
 * ========================================================================= */

static void lsp_analyze_doc(LspServer *srv, LspDoc *doc) {
    lsp_doc_clear_analysis(doc);
    zeus_arena_init(&doc->arena, 32u * 1024u);
    zeus_interner_init(&doc->interner, &doc->arena);
    zeus_diag_init(&doc->diags, &doc->arena);
    doc->parsed = true;

    const LspCompileCmd *cc = lsp_find_ccmd(srv, doc->fs_path);
    bool c23 = srv->c23_mode || (cc != NULL && cc->has_c23_flag && cc->c23_mode);
    uint32_t sc_flags = srv->safec_flags | (cc != NULL ? cc->safec_flags : 0u);
    ZeusSafeCBoundsMode sc_bounds = (cc != NULL && cc->has_safec_flag && cc->safec_bounds != ZEUS_SAFEC_BOUNDS_DEFAULT)
                                       ? cc->safec_bounds
                                       : srv->safec_bounds;
    bool safec_on = (sc_flags & ZEUS_SAFEC_ENABLE) != 0u;

    /* Assemble include paths: doc_dir + srv->inc_dirs + cc->inc_dirs + sys_dirs */
    char *doc_dir = path_dirname(doc->fs_path);
    size_t max_inc = 1u + srv->inc_count + srv->sys_count +
                     (cc != NULL ? (cc->inc_count + cc->sys_count + 1u) : 0u);
    const char **incs = (const char **)calloc(max_inc + 1u, sizeof(const char *));
    size_t n_user = 0u;
    size_t n_inc = 0u;
    if (incs != NULL) {
        if (doc_dir != NULL) { incs[n_inc++] = doc_dir; n_user++; }
        for (size_t i = 0u; i < srv->inc_count; i++) { incs[n_inc++] = srv->inc_dirs[i]; n_user++; }
        if (cc != NULL) {
            if (cc->directory != NULL) { incs[n_inc++] = cc->directory; n_user++; }
            for (size_t i = 0u; i < cc->inc_count; i++) { incs[n_inc++] = cc->inc_dirs[i]; n_user++; }
        }
        for (size_t i = 0u; i < srv->sys_count; i++) {
            incs[n_inc++] = srv->sys_dirs[i];
            zeus_diag_add_system_dir(&doc->diags, srv->sys_dirs[i]);
        }
        if (cc != NULL) {
            for (size_t i = 0u; i < cc->sys_count; i++) {
                incs[n_inc++] = cc->sys_dirs[i];
                zeus_diag_add_system_dir(&doc->diags, cc->sys_dirs[i]);
            }
        }
    }

    size_t max_defs = srv->def_count + (cc != NULL ? cc->def_count : 0u);
    ZeusCppDefine *defs = max_defs > 0u ? (ZeusCppDefine *)calloc(max_defs, sizeof(ZeusCppDefine)) : NULL;
    size_t n_defs = 0u;
    if (defs != NULL) {
        for (size_t i = 0u; i < srv->def_count; i++) {
            defs[n_defs].name = srv->defs[i].name;
            defs[n_defs].value = srv->defs[i].value;
            n_defs++;
        }
        if (cc != NULL) {
            for (size_t i = 0u; i < cc->def_count; i++) {
                defs[n_defs].name = cc->defs[i].name;
                defs[n_defs].value = cc->defs[i].value;
                n_defs++;
            }
        }
    }

    /* Advance file-cache epoch so disk headers are stat'd at most once per analysis.
     * Open LSP documents are overlaid directly via lsp_open_doc_overlay_cb under their
     * exact filesystem paths so on_include_cb always tracks header dependencies cleanly. */
    lsp_file_cache_next_epoch(&srv->file_cache);

    ZeusCppOptions copts;
    memset(&copts, 0, sizeof(copts));
    copts.include_paths = incs;
    copts.include_path_count = n_inc;
    copts.user_include_count = n_user;
    copts.defines = defs;
    copts.define_count = n_defs;
    copts.file_cache_cb = lsp_file_cache_cpp_cb;
    copts.file_cache_ud = &srv->file_cache;
    copts.on_include_cb = lsp_doc_on_include_cb;
    copts.on_include_ud = doc;
    copts.safec_mode = safec_on;
    copts.c23_mode = c23;
    const char *fi_safec[1];
    if (safec_on) {
#if defined(ZEUS_BUILTIN_INCLUDE_DIR)
        fi_safec[0] = ZEUS_BUILTIN_INCLUDE_DIR "/safec.h";
#else
        fi_safec[0] = "<builtin>/safec.h";
#endif
        copts.force_includes = fi_safec;
        copts.force_include_count = 1u;
    }

    ZeusArena cpp_arena;
    zeus_arena_init(&cpp_arena, 32u * 1024u);
    zeus_diag_register_source(&doc->diags, doc->fs_path, doc->text, doc->len);

    ZeusTokenList tokens;
    bool pp_ok = zeus_preprocess(doc->fs_path, doc->text, doc->len, srv->target, &copts,
                                &cpp_arena, &doc->interner, &doc->diags, &tokens);
    for (uint32_t fi = 0u; fi < tokens.file_count; fi++) {
        if (tokens.files[fi] != NULL) {
            tokens.files[fi] = zeus_intern(&doc->interner, tokens.files[fi]).ptr;
        }
    }
    zeus_arena_free(&cpp_arena);

    if (pp_ok) {
        bool parse_ok = zeus_parse_ide(&tokens, srv->target, &doc->arena, &doc->interner,
                                      &doc->diags, safec_on, c23, &doc->prog);
        if (parse_ok && safec_on) {
            (void)zeus_safec_check_program(&doc->prog, srv->target, &doc->arena, &doc->interner,
                                          &doc->diags, sc_flags, sc_bounds, ZEUS_DUMP_NONE, NULL);
        }
        lsp_index_update_tu(&srv->index, doc->fs_path, &doc->prog, &tokens,
                            (const char *const *)srv->sys_dirs, srv->sys_count);
    }
    zeus_token_list_free(&tokens);
    free(defs);
    free(incs);
    free(doc_dir);
}

/* Parse a background workspace TU strictly to populate the cross-TU index, then
 * immediately free its AST & token buffers so workspace RAM stays minimal. */
static void lsp_index_one_file(LspServer *srv, const char *fs_path) {
    if (srv == NULL || fs_path == NULL || fs_path[0] == '\0') { return; }
    for (size_t i = 0u; i < srv->doc_count; i++) {
        if (srv->docs[i]->fs_path != NULL && strcmp(srv->docs[i]->fs_path, fs_path) == 0 &&
            srv->docs[i]->parsed) {
            return;
        }
    }
    if (lsp_index_tu_is_fresh(&srv->index, fs_path)) { return; }

    const char *src_buf = NULL;
    size_t src_len = 0u;
    bool not_found = false;
    if (!lsp_file_cache_cpp_cb(fs_path, &src_buf, &src_len, &not_found, &srv->file_cache) ||
        not_found || src_buf == NULL) {
        return;
    }

    const LspCompileCmd *cc = lsp_find_ccmd(srv, fs_path);
    bool c23 = srv->c23_mode || (cc != NULL && cc->has_c23_flag && cc->c23_mode);
    uint32_t sc_flags = srv->safec_flags | (cc != NULL ? cc->safec_flags : 0u);
    bool safec_on = (sc_flags & ZEUS_SAFEC_ENABLE) != 0u;

    char *doc_dir = path_dirname(fs_path);
    size_t max_inc = 1u + srv->inc_count + srv->sys_count +
                     (cc != NULL ? (cc->inc_count + cc->sys_count + 1u) : 0u);
    const char **incs = (const char **)calloc(max_inc + 1u, sizeof(const char *));
    size_t n_user = 0u;
    size_t n_inc = 0u;
    if (incs != NULL) {
        if (doc_dir != NULL) { incs[n_inc++] = doc_dir; n_user++; }
        for (size_t i = 0u; i < srv->inc_count; i++) { incs[n_inc++] = srv->inc_dirs[i]; n_user++; }
        if (cc != NULL) {
            if (cc->directory != NULL) { incs[n_inc++] = cc->directory; n_user++; }
            for (size_t i = 0u; i < cc->inc_count; i++) { incs[n_inc++] = cc->inc_dirs[i]; n_user++; }
        }
        for (size_t i = 0u; i < srv->sys_count; i++) { incs[n_inc++] = srv->sys_dirs[i]; }
        if (cc != NULL) {
            for (size_t i = 0u; i < cc->sys_count; i++) { incs[n_inc++] = cc->sys_dirs[i]; }
        }
    }

    size_t max_defs = srv->def_count + (cc != NULL ? cc->def_count : 0u);
    ZeusCppDefine *defs = max_defs > 0u ? (ZeusCppDefine *)calloc(max_defs, sizeof(ZeusCppDefine)) : NULL;
    size_t n_defs = 0u;
    if (defs != NULL) {
        for (size_t i = 0u; i < srv->def_count; i++) {
            defs[n_defs].name = srv->defs[i].name;
            defs[n_defs].value = srv->defs[i].value;
            n_defs++;
        }
        if (cc != NULL) {
            for (size_t i = 0u; i < cc->def_count; i++) {
                defs[n_defs].name = cc->defs[i].name;
                defs[n_defs].value = cc->defs[i].value;
                n_defs++;
            }
        }
    }

    ZeusCppOptions copts;
    memset(&copts, 0, sizeof(copts));
    copts.include_paths = incs;
    copts.include_path_count = n_inc;
    copts.user_include_count = n_user;
    copts.defines = defs;
    copts.define_count = n_defs;
    copts.file_cache_cb = lsp_file_cache_cpp_cb;
    copts.file_cache_ud = &srv->file_cache;
    copts.safec_mode = safec_on;
    copts.c23_mode = c23;
    const char *fi_safec[1];
    if (safec_on) {
#if defined(ZEUS_BUILTIN_INCLUDE_DIR)
        fi_safec[0] = ZEUS_BUILTIN_INCLUDE_DIR "/safec.h";
#else
        fi_safec[0] = "<builtin>/safec.h";
#endif
        copts.force_includes = fi_safec;
        copts.force_include_count = 1u;
    }

    ZeusArena arena, cpp_arena;
    zeus_arena_init(&arena, 32u * 1024u);
    zeus_arena_init(&cpp_arena, 32u * 1024u);
    ZeusInterner interner;
    zeus_interner_init(&interner, &arena);
    ZeusDiagList diags;
    zeus_diag_init(&diags, &arena);
    ZeusTokenList tokens;
    bool pp_ok = zeus_preprocess(fs_path, src_buf, src_len, srv->target, &copts,
                                &cpp_arena, &interner, &diags, &tokens);
    for (uint32_t fi = 0u; fi < tokens.file_count; fi++) {
        if (tokens.files[fi] != NULL) {
            tokens.files[fi] = zeus_intern(&interner, tokens.files[fi]).ptr;
        }
    }
    zeus_arena_free(&cpp_arena);
    if (pp_ok) {
        ZeusProgram prog;
        memset(&prog, 0, sizeof(prog));
        (void)zeus_parse_ide(&tokens, srv->target, &arena, &interner, &diags, safec_on, c23, &prog);
        lsp_index_update_tu(&srv->index, fs_path, &prog, &tokens,
                            (const char *const *)srv->sys_dirs, srv->sys_count);
    }
    zeus_token_list_free(&tokens);
    zeus_diag_free(&diags);
    zeus_interner_free(&interner);
    zeus_arena_free(&arena);
    free(defs);
    free(incs);
    free(doc_dir);
}

#define LSP_MAX_WORKSPACE_TUS 512u

static void lsp_ensure_workspace_indexed(LspServer *srv) {
    if (srv == NULL || srv->workspace_indexed) { return; }
    srv->workspace_indexed = true;

    /* Single epoch across workspace indexing so shared headers are stat'd once */
    lsp_file_cache_next_epoch(&srv->file_cache);

    if (srv->ccmd_count > 0u) {
        size_t lim = srv->ccmd_count < LSP_MAX_WORKSPACE_TUS ? srv->ccmd_count : LSP_MAX_WORKSPACE_TUS;
        for (size_t i = 0u; i < lim; i++) {
            const char *f = srv->ccmds[i].file;
            if (f == NULL || f[0] == '\0') { continue; }
            if (f[0] != '/' && f[0] != '\\' && srv->ccmds[i].directory != NULL) {
                char joined[1024];
                (void)snprintf(joined, sizeof(joined), "%s/%s", srv->ccmds[i].directory, f);
                lsp_index_one_file(srv, joined);
            } else {
                lsp_index_one_file(srv, f);
            }
        }
        return;
    }

    const char *scan_dir = srv->root_path;
    char *fallback_dir = NULL;
    if ((scan_dir == NULL || scan_dir[0] == '\0') && srv->doc_count > 0u &&
        srv->docs[0]->fs_path != NULL) {
        fallback_dir = path_dirname(srv->docs[0]->fs_path);
        scan_dir = fallback_dir;
    }
    if (scan_dir != NULL && scan_dir[0] != '\0') {
        char **files = NULL;
        size_t n = lsp_index_discover_c_files(scan_dir, &files, LSP_MAX_WORKSPACE_TUS);
        for (size_t i = 0u; i < n; i++) {
            lsp_index_one_file(srv, files[i]);
            free(files[i]);
        }
        free(files);
    }
    free(fallback_dir);
}

static bool lsp_path_is_header(const char *path) {
    if (path == NULL) { return false; }
    size_t n = strlen(path);
    return n > 2u && strcmp(path + n - 2u, ".h") == 0;
}

static void lsp_publish_diagnostics(const LspDoc *doc, bool clear_only);

static void lsp_reanalyze_dependents(LspServer *srv, const char *hdr_path) {
    if (srv == NULL || hdr_path == NULL || !lsp_path_is_header(hdr_path)) { return; }
    for (size_t i = 0u; i < srv->doc_count; i++) {
        LspDoc *d = srv->docs[i];
        if (d == NULL || d->fs_path == NULL) { continue; }
        if (strcmp(d->fs_path, hdr_path) == 0) { continue; }
        if (lsp_doc_depends_on(d, hdr_path)) {
            lsp_analyze_doc(srv, d);
            lsp_publish_diagnostics(d, false);
        }
    }
}

/* =========================================================================
 * JSON-RPC Response / Notification Emission
 * ========================================================================= */

static void lsp_send_result(const ZeusJsonVal *id, const char *result_json, size_t result_len) {
    ZeusBuf b;
    zeus_buf_init(&b);
    (void)zeus_buf_push_str(&b, "{\"jsonrpc\":\"2.0\",\"id\":");
    (void)zeus_json_buf_val(&b, id);
    (void)zeus_buf_push_str(&b, ",\"result\":");
    (void)zeus_buf_push_bytes(&b, result_json, result_len);
    (void)zeus_buf_push_u8(&b, '}');
    (void)zeus_jsonrpc_write_message(stdout, (const char *)b.data, b.len);
    zeus_buf_free(&b);
}

static void lsp_send_notification(const char *method, const char *params_json, size_t params_len) {
    ZeusBuf b;
    zeus_buf_init(&b);
    (void)zeus_buf_push_str(&b, "{\"jsonrpc\":\"2.0\",\"method\":");
    (void)zeus_json_buf_str(&b, method);
    (void)zeus_buf_push_str(&b, ",\"params\":");
    (void)zeus_buf_push_bytes(&b, params_json, params_len);
    (void)zeus_buf_push_u8(&b, '}');
    (void)zeus_jsonrpc_write_message(stdout, (const char *)b.data, b.len);
    zeus_buf_free(&b);
}

static void lsp_publish_diagnostics(const LspDoc *doc, bool clear_only) {
    ZeusBuf b;
    zeus_buf_init(&b);
    (void)zeus_buf_push_str(&b, "{\"uri\":");
    (void)zeus_json_buf_str(&b, doc->uri);
    (void)zeus_buf_push_str(&b, ",\"diagnostics\":[");
    if (!clear_only && doc->parsed) {
        bool first = true;
        for (size_t i = 0u; i < doc->diags.count; i++) {
            const ZeusDiag *d = &doc->diags.items[i];
            if (d->loc.filename != NULL && doc->fs_path != NULL &&
                !paths_match_doc(d->loc.filename, doc->fs_path)) {
                continue;
            }
            if (!first) { (void)zeus_buf_push_u8(&b, ','); }
            first = false;
            uint32_t ln = d->loc.line > 0u ? (d->loc.line - 1u) : 0u;
            uint32_t ch = d->loc.col > 0u ? (d->loc.col - 1u) : 0u;
            uint32_t end_ch = ch + (d->loc.length > 0u ? d->loc.length : 1u);
            int sev = 1;
            if (d->severity == ZEUS_DIAG_WARNING) { sev = 2; }
            else if (d->severity == ZEUS_DIAG_NOTE) { sev = 3; }

            const char *msg = d->message != NULL ? d->message : "";
            char code_buf[16];
            code_buf[0] = '\0';
            const char *source = "zeus";
            if (msg[0] == '[' && msg[1] == 'S' && msg[2] == 'C') {
                size_t k = 3u;
                while (msg[k] >= '0' && msg[k] <= '9' && k < 10u) { k++; }
                if (k > 3u && msg[k] == ']') {
                    size_t clen = k - 1u;
                    if (clen >= sizeof(code_buf)) { clen = sizeof(code_buf) - 1u; }
                    memcpy(code_buf, msg + 1u, clen);
                    code_buf[clen] = '\0';
                    source = "zeus-safec";
                    msg += k + 1u;
                    if (*msg == ' ') { msg++; }
                }
            }
            char rbuf[256];
            (void)snprintf(rbuf, sizeof(rbuf),
                           "{\"range\":{\"start\":{\"line\":%u,\"character\":%u},"
                           "\"end\":{\"line\":%u,\"character\":%u}},\"severity\":%d,",
                           ln, ch, ln, end_ch, sev);
            (void)zeus_buf_push_str(&b, rbuf);
            if (code_buf[0] != '\0') {
                (void)zeus_buf_push_str(&b, "\"code\":");
                (void)zeus_json_buf_str(&b, code_buf);
                (void)zeus_buf_push_u8(&b, ',');
            }
            (void)zeus_buf_push_str(&b, "\"source\":");
            (void)zeus_json_buf_str(&b, source);
            (void)zeus_buf_push_str(&b, ",\"message\":");
            (void)zeus_json_buf_str(&b, msg);
            (void)zeus_buf_push_u8(&b, '}');
        }
    }
    (void)zeus_buf_push_str(&b, "]}");
    lsp_send_notification("textDocument/publishDiagnostics", (const char *)b.data, b.len);
    zeus_buf_free(&b);
}

/* =========================================================================
 * Source Text Cursor Helpers
 * ========================================================================= */

static bool lsp_parse_pos(const ZeusJsonVal *pos, uint32_t *out_line0, uint32_t *out_col0) {
    if (pos == NULL || pos->kind != ZEUS_JSON_OBJECT) { return false; }
    int64_t ln = zeus_json_get_i64(pos, "line", -1);
    int64_t ch = zeus_json_get_i64(pos, "character", -1);
    if (ln < 0 || ch < 0 || ln > (int64_t)UINT32_MAX || ch > (int64_t)UINT32_MAX) {
        return false;
    }
    *out_line0 = (uint32_t)ln;
    *out_col0 = (uint32_t)ch;
    return true;
}

static bool doc_line_col_to_offset(const LspDoc *doc, uint32_t line0, uint32_t col0, size_t *out_off) {
    uint32_t cur_line = 0u;
    size_t pos = 0u;
    while (pos < doc->len && cur_line < line0) {
        if (doc->text[pos] == '\n') { cur_line++; }
        pos++;
    }
    if (cur_line != line0) { return false; }
    size_t line_end = pos;
    while (line_end < doc->len && doc->text[line_end] != '\n') { line_end++; }
    /* Convert LSP UTF-16 code units (col0) to UTF-8 byte offset safely */
    size_t off = pos;
    uint32_t u16 = 0u;
    while (off < line_end && u16 < col0) {
        unsigned char c = (unsigned char)doc->text[off];
        if (c < 0x80u) {
            off += 1u;
            u16 += 1u;
        } else if ((c & 0xE0u) == 0xC0u) {
            off += (off + 2u <= line_end) ? 2u : 1u;
            u16 += 1u;
        } else if ((c & 0xF0u) == 0xE0u) {
            off += (off + 3u <= line_end) ? 3u : 1u;
            u16 += 1u;
        } else if ((c & 0xF8u) == 0xF0u) {
            off += (off + 4u <= line_end) ? 4u : 1u;
            u16 += 2u; /* Supplementary plane codepoint = 2 UTF-16 code units */
        } else {
            off += 1u;
            u16 += 1u;
        }
    }
    *out_off = off;
    return true;
}

static bool doc_word_at(const LspDoc *doc, uint32_t line0, uint32_t col0,
                        char *out_word, size_t cap, size_t *out_start_off, size_t *out_end_off) {
    size_t off = 0u;
    if (!doc_line_col_to_offset(doc, line0, col0, &off)) { return false; }
    size_t s = off;
    if (s > 0u && (s == doc->len || !is_ident_char(doc->text[s])) && is_ident_char(doc->text[s - 1u])) {
        s--;
    }
    if (s >= doc->len || !is_ident_char(doc->text[s])) { return false; }
    while (s > 0u && is_ident_char(doc->text[s - 1u])) { s--; }
    size_t e = s;
    while (e < doc->len && is_ident_char(doc->text[e])) { e++; }
    size_t wlen = e - s;
    if (wlen == 0u || wlen >= cap) { return false; }
    memcpy(out_word, doc->text + s, wlen);
    out_word[wlen] = '\0';
    if (out_start_off != NULL) { *out_start_off = s; }
    if (out_end_off != NULL) { *out_end_off = e; }
    return true;
}

/* Check if cursor is on a #include "..." or #include <...> line */
static bool doc_include_at_line(const LspDoc *doc, uint32_t line0,
                                char *out_name, size_t cap, bool *out_angled) {
    size_t off = 0u;
    if (!doc_line_col_to_offset(doc, line0, 0u, &off)) { return false; }
    size_t end = off;
    while (end < doc->len && doc->text[end] != '\n' && doc->text[end] != '\r') { end++; }
    const char *p = doc->text + off;
    const char *e = doc->text + end;
    while (p < e && (*p == ' ' || *p == '\t')) { p++; }
    if (p >= e || *p != '#') { return false; }
    p++;
    while (p < e && (*p == ' ' || *p == '\t')) { p++; }
    if ((size_t)(e - p) < 7u || memcmp(p, "include", 7u) != 0) { return false; }
    p += 7u;
    while (p < e && (*p == ' ' || *p == '\t')) { p++; }
    if (p >= e || (*p != '"' && *p != '<')) { return false; }
    bool angled = (*p == '<');
    char close_ch = angled ? '>' : '"';
    p++;
    const char *start = p;
    while (p < e && *p != close_ch) { p++; }
    size_t n = (size_t)(p - start);
    if (n == 0u || n >= cap) { return false; }
    memcpy(out_name, start, n);
    out_name[n] = '\0';
    if (out_angled != NULL) { *out_angled = angled; }
    return true;
}

static char *resolve_include_path(const LspServer *srv, const LspDoc *doc,
                                  const char *inc_name, bool angled) {
    char cand[1024];
    const LspCompileCmd *cc = lsp_find_ccmd(srv, doc->fs_path);
    if (!angled && doc->fs_path != NULL) {
        char *dir = path_dirname(doc->fs_path);
        if (dir != NULL) {
            (void)snprintf(cand, sizeof(cand), "%s/%s", dir, inc_name);
            free(dir);
            if (lsp_file_exists(cand)) { return lsp_strdup(cand); }
        }
    }
    for (size_t i = 0u; i < srv->inc_count; i++) {
        (void)snprintf(cand, sizeof(cand), "%s/%s", srv->inc_dirs[i], inc_name);
        if (lsp_file_exists(cand)) { return lsp_strdup(cand); }
    }
    if (cc != NULL) {
        for (size_t i = 0u; i < cc->inc_count; i++) {
            (void)snprintf(cand, sizeof(cand), "%s/%s", cc->inc_dirs[i], inc_name);
            if (lsp_file_exists(cand)) { return lsp_strdup(cand); }
        }
    }
    for (size_t i = 0u; i < srv->sys_count; i++) {
        (void)snprintf(cand, sizeof(cand), "%s/%s", srv->sys_dirs[i], inc_name);
        if (lsp_file_exists(cand)) { return lsp_strdup(cand); }
    }
    if (cc != NULL) {
        for (size_t i = 0u; i < cc->sys_count; i++) {
            (void)snprintf(cand, sizeof(cand), "%s/%s", cc->sys_dirs[i], inc_name);
            if (lsp_file_exists(cand)) { return lsp_strdup(cand); }
        }
    }
    return NULL;
}

/* =========================================================================
 * AST Lookup Helpers (Enclosing Function, Member Chain, Symbols)
 * ========================================================================= */

static const ZeusFunc *find_enclosing_func(const LspDoc *doc, uint32_t line1) {
    const ZeusFunc *best = NULL;
    for (const ZeusFunc *fn = doc->prog.funcs; fn != NULL; fn = fn->next) {
        if (!fn->is_defined || fn->loc.filename == NULL) { continue; }
        if (!paths_match_doc(fn->loc.filename, doc->fs_path)) { continue; }
        if (fn->loc.line <= line1) {
            if (best == NULL || fn->loc.line >= best->loc.line) {
                best = fn;
            }
        }
    }
    return best;
}

static const ZeusVar *find_var_in_func(const ZeusFunc *fn, const char *name) {
    if (fn == NULL || name == NULL) { return NULL; }
    for (uint32_t i = 0u; i < fn->param_count; i++) {
        if (fn->params[i] != NULL && fn->params[i]->name.ptr != NULL &&
            strcmp(fn->params[i]->name.ptr, name) == 0) {
            return fn->params[i];
        }
    }
    for (const ZeusVar *v = fn->locals_head; v != NULL; v = v->next_local) {
        if (v->name.ptr != NULL && strcmp(v->name.ptr, name) == 0) {
            return v;
        }
    }
    return NULL;
}

static const ZeusGlobal *find_global_by_name(const ZeusProgram *prog, const char *name) {
    const ZeusGlobal *best = NULL;
    for (const ZeusGlobal *g = prog->globals; g != NULL; g = g->next) {
        if (g->name.ptr != NULL && strcmp(g->name.ptr, name) == 0) {
            if (g->is_defined || best == NULL) { best = g; }
        }
    }
    return best;
}

static const ZeusFunc *find_func_by_name(const ZeusProgram *prog, const char *name) {
    const ZeusFunc *best = NULL;
    for (const ZeusFunc *fn = prog->funcs; fn != NULL; fn = fn->next) {
        if (fn->name.ptr != NULL && strcmp(fn->name.ptr, name) == 0) {
            if (fn->is_defined || best == NULL) { best = fn; }
        }
    }
    return best;
}

static const ZeusTypeDecl *find_type_decl_by_name(const ZeusProgram *prog, const char *name) {
    const ZeusTypeDecl *best = NULL;
    for (const ZeusTypeDecl *td = prog->type_decls; td != NULL; td = td->next) {
        if (td->name.ptr != NULL && strcmp(td->name.ptr, name) == 0) {
            if (td->type != NULL && td->type->is_complete) { return td; }
            if (best == NULL) { best = td; }
        }
    }
    return best;
}

static const ZeusEnumConstDecl *find_enum_const_by_name(const ZeusProgram *prog, const char *name) {
    for (const ZeusEnumConstDecl *ed = prog->enum_decls; ed != NULL; ed = ed->next) {
        if (ed->name.ptr != NULL && strcmp(ed->name.ptr, name) == 0) {
            return ed;
        }
    }
    return NULL;
}

static const ZeusField *find_field_in_agg(const ZeusType *ty, const char *name, uint64_t *out_off) {
    if (ty == NULL || name == NULL) { return NULL; }
    if (ty->kind == TY_PTR && ty->base != NULL) { ty = ty->base; }
    if (ty->kind != TY_STRUCT && ty->kind != TY_UNION) { return NULL; }
    for (const ZeusField *f = ty->fields; f != NULL; f = f->next) {
        if (f->name.ptr != NULL && strcmp(f->name.ptr, name) == 0) {
            if (out_off != NULL) { *out_off = f->offset; }
            return f;
        }
        if ((f->name.ptr == NULL || f->name.len == 0u) && f->type != NULL &&
            (f->type->kind == TY_STRUCT || f->type->kind == TY_UNION)) {
            uint64_t sub_off = 0u;
            const ZeusField *sub = find_field_in_agg(f->type, name, &sub_off);
            if (sub != NULL) {
                if (out_off != NULL) { *out_off = f->offset + sub_off; }
                return sub;
            }
        }
    }
    return NULL;
}

/* Resolve a member chain expression ending just before '.' or '->' (e.g. "p" or "a.b->c") */
static const ZeusType *resolve_expr_type_before_dot(const LspDoc *doc, const ZeusFunc *encl,
                                                   size_t dot_pos, bool is_arrow) {
    /* Walk backwards over identifier / '.' / '->' / '[...]' chain */
    size_t end = dot_pos;
    while (end > 0u && (doc->text[end - 1u] == ' ' || doc->text[end - 1u] == '\t')) { end--; }
    size_t start = end;
    int brk = 0;
    while (start > 0u) {
        char c = doc->text[start - 1u];
        if (c == ']') { brk++; start--; continue; }
        if (c == '[') {
            if (brk > 0) { brk--; start--; continue; }
            break;
        }
        if (brk > 0) { start--; continue; }
        if (is_ident_char(c) || c == '.') { start--; continue; }
        if (c == '>' && start >= 2u && doc->text[start - 2u] == '-') {
            start -= 2u;
            continue;
        }
        break;
    }
    if (start >= end) { return NULL; }

    const char *p = doc->text + start;
    const char *e = doc->text + end;
    const ZeusType *cur_ty = NULL;
    bool first = true;
    while (p < e) {
        if (!is_ident_start(*p)) { return NULL; }
        const char *id_s = p;
        while (p < e && is_ident_char(*p)) { p++; }
        size_t id_len = (size_t)(p - id_s);
        if (id_len >= 128u) { return NULL; }
        char id[128];
        memcpy(id, id_s, id_len);
        id[id_len] = '\0';

        if (first) {
            first = false;
            const ZeusVar *v = find_var_in_func(encl, id);
            if (v != NULL) { cur_ty = v->type; }
            else {
                const ZeusGlobal *g = find_global_by_name(&doc->prog, id);
                if (g != NULL) { cur_ty = g->type; }
            }
            if (cur_ty == NULL) { return NULL; }
        } else {
            const ZeusField *f = find_field_in_agg(cur_ty, id, NULL);
            if (f == NULL) { return NULL; }
            cur_ty = f->type;
        }

        /* Handle optional subscript [i] */
        while (p < e && *p == '[') {
            int d = 1;
            p++;
            while (p < e && d > 0) {
                if (*p == '[') { d++; }
                else if (*p == ']') { d--; }
                p++;
            }
            if (cur_ty != NULL && (cur_ty->kind == TY_ARRAY || cur_ty->kind == TY_PTR)) {
                cur_ty = cur_ty->base;
            }
        }
        if (p < e) {
            if (*p == '.') { p++; }
            else if (*p == '-' && p + 1 < e && p[1] == '>') {
                p += 2;
                if (cur_ty != NULL && cur_ty->kind == TY_PTR) { cur_ty = cur_ty->base; }
            } else {
                break;
            }
        }
    }
    if (cur_ty != NULL && is_arrow) {
        if (cur_ty->kind == TY_PTR) { cur_ty = cur_ty->base; }
        else { return NULL; }
    }
    if (cur_ty != NULL && (cur_ty->kind == TY_STRUCT || cur_ty->kind == TY_UNION)) {
        return cur_ty;
    }
    return NULL;
}

/* Check if the word at [word_start, word_end) is preceded by '.' or '->' */
static const ZeusField *resolve_member_at_word(const LspDoc *doc, const ZeusFunc *encl,
                                              size_t word_start, const char *field_name,
                                              const ZeusType **out_owner, uint64_t *out_off) {
    size_t p = word_start;
    while (p > 0u && (doc->text[p - 1u] == ' ' || doc->text[p - 1u] == '\t')) { p--; }
    bool is_arrow = false;
    size_t op_pos = 0u;
    if (p >= 1u && doc->text[p - 1u] == '.') {
        op_pos = p - 1u;
    } else if (p >= 2u && doc->text[p - 1u] == '>' && doc->text[p - 2u] == '-') {
        is_arrow = true;
        op_pos = p - 2u;
    } else {
        return NULL;
    }
    const ZeusType *agg = resolve_expr_type_before_dot(doc, encl, op_pos, is_arrow);
    if (agg == NULL) { return NULL; }
    if (out_owner != NULL) { *out_owner = agg; }
    return find_field_in_agg(agg, field_name, out_off);
}

/* =========================================================================
 * Hover Formatting (ZeusType + Struct Byte-Offset Table + Safe C Contracts)
 * ========================================================================= */

static void append_safec_type_meta(ZeusBuf *out, const ZeusType *ty) {
    if (ty == NULL || ty->safec == NULL) { return; }
    const ZeusSafeCTypeMeta *sc = ty->safec;
    bool any = false;
    ZeusBuf tmp;
    zeus_buf_init(&tmp);
    switch ((ZeusSafeCNullability)sc->nullability) {
        case SC_NULL_NONNULL:  (void)zeus_buf_push_str(&tmp, " `_Nonnull`"); any = true; break;
        case SC_NULL_NULLABLE: (void)zeus_buf_push_str(&tmp, " `_Nullable`"); any = true; break;
        default: break;
    }
    switch ((ZeusSafeCPtrKind)sc->ptr_kind) {
        case SC_PTR_OWNED:      (void)zeus_buf_push_str(&tmp, " `_Owned`"); any = true; break;
        case SC_PTR_STATIC:     (void)zeus_buf_push_str(&tmp, " `_Static`"); any = true; break;
        case SC_PTR_UNCHECKED:  (void)zeus_buf_push_str(&tmp, " `_Unchecked`"); any = true; break;
        case SC_PTR_EMPTIES:    (void)zeus_buf_push_str(&tmp, " `_Empties`"); any = true; break;
        case SC_PTR_IN_POOL:    (void)zeus_buf_push_str(&tmp, " `_In_pool`"); any = true; break;
        case SC_PTR_IN_POOL_OF: (void)zeus_buf_push_str(&tmp, " `_In_pool_of`"); any = true; break;
        default: break;
    }
    switch ((ZeusSafeCBoundsKind)sc->bounds_kind) {
        case SC_BND_SINGLE:               (void)zeus_buf_push_str(&tmp, " `_Single`"); any = true; break;
        case SC_BND_BIDI:                 (void)zeus_buf_push_str(&tmp, " `_Bidi_indexable`"); any = true; break;
        case SC_BND_INDEXABLE:            (void)zeus_buf_push_str(&tmp, " `_Indexable`"); any = true; break;
        case SC_BND_UNSAFE_INDEXABLE:     (void)zeus_buf_push_str(&tmp, " `_Unsafe_indexable`"); any = true; break;
        case SC_BND_COUNTED_BY:           (void)zeus_buf_push_str(&tmp, " `_Counted_by`"); any = true; break;
        case SC_BND_COUNTED_BY_OR_NULL:   (void)zeus_buf_push_str(&tmp, " `_Counted_by_or_null`"); any = true; break;
        case SC_BND_SIZED_BY:             (void)zeus_buf_push_str(&tmp, " `_Sized_by`"); any = true; break;
        case SC_BND_SIZED_BY_OR_NULL:     (void)zeus_buf_push_str(&tmp, " `_Sized_by_or_null`"); any = true; break;
        case SC_BND_ENDED_BY:             (void)zeus_buf_push_str(&tmp, " `_Ended_by`"); any = true; break;
        case SC_BND_TERMINATED_BY:        (void)zeus_buf_push_str(&tmp, " `_Null_terminated`"); any = true; break;
        default: break;
    }
    if (sc->is_noescape) { (void)zeus_buf_push_str(&tmp, " `_Noescape`"); any = true; }
    if (sc->is_send) { (void)zeus_buf_push_str(&tmp, " `_Send`"); any = true; }
    if (sc->is_null_terminated) { (void)zeus_buf_push_str(&tmp, " `_Null_terminated`"); any = true; }
    if (any) {
        (void)zeus_buf_push_str(out, "\n\n**Safe C:**");
        (void)zeus_buf_push_bytes(out, tmp.data, tmp.len);
    }
    zeus_buf_free(&tmp);
}

static void append_struct_layout_table(ZeusBuf *out, const ZeusType *agg) {
    if (agg == NULL || (agg->kind != TY_STRUCT && agg->kind != TY_UNION) || !agg->is_complete) {
        return;
    }
    char hdr[256];
    (void)snprintf(hdr, sizeof(hdr),
                   "\n\n`sizeof` = **%llu** bytes, `alignof` = **%u** bytes\n\n"
                   "| Field | Type | Offset | Size |\n"
                   "| --- | --- | ---: | ---: |\n",
                   (unsigned long long)agg->size, agg->align);
    (void)zeus_buf_push_str(out, hdr);
    for (const ZeusField *f = agg->fields; f != NULL; f = f->next) {
        ZeusBuf tname;
        zeus_buf_init(&tname);
        zeus_repl_format_type_name(&tname, f->type);
        (void)zeus_buf_push_u8(&tname, '\0');
        char row[256];
        (void)snprintf(row, sizeof(row), "| `%s` | `%s` | +%llu | %llu |\n",
                       (f->name.ptr != NULL && f->name.len > 0u) ? f->name.ptr : "<anon>",
                       (const char *)tname.data,
                       (unsigned long long)f->offset,
                       f->type != NULL ? (unsigned long long)f->type->size : 0ull);
        (void)zeus_buf_push_str(out, row);
        zeus_buf_free(&tname);
    }
}

static void handle_hover(LspServer *srv, const ZeusJsonVal *id, const ZeusJsonVal *params) {
    const ZeusJsonVal *td = zeus_json_obj_get(params, "textDocument");
    const ZeusJsonVal *pos = zeus_json_obj_get(params, "position");
    const char *uri = zeus_json_get_str(td, "uri");
    uint32_t line0 = 0u, col0 = 0u;
    LspDoc *doc = lsp_find_doc(srv, uri);
    if (doc == NULL || !doc->parsed || !lsp_parse_pos(pos, &line0, &col0)) {
        lsp_send_result(id, "null", 4u);
        return;
    }

    char word[128];
    size_t ws = 0u, we = 0u;
    if (!doc_word_at(doc, line0, col0, word, sizeof(word), &ws, &we)) {
        lsp_send_result(id, "null", 4u);
        return;
    }

    const ZeusFunc *encl = find_enclosing_func(doc, line0 + 1u);
    ZeusBuf md;
    zeus_buf_init(&md);

    /* 1. Member access (v.field or p->field) */
    const ZeusType *owner = NULL;
    uint64_t foff = 0u;
    const ZeusField *fld = resolve_member_at_word(doc, encl, ws, word, &owner, &foff);
    if (fld != NULL && fld->type != NULL) {
        ZeusBuf decl;
        zeus_buf_init(&decl);
        zeus_repl_format_type_decl(&decl, fld->type, word, false, false);
        (void)zeus_buf_push_u8(&decl, '\0');
        (void)zeus_buf_push_str(&md, "```c\n");
        (void)zeus_buf_push_str(&md, (const char *)decl.data);
        (void)zeus_buf_push_str(&md, ";\n```\n\n");
        char meta[256];
        (void)snprintf(meta, sizeof(meta), "Field offset: **+%llu** bytes, `sizeof` = **%llu**, `alignof` = **%u**",
                       (unsigned long long)foff, (unsigned long long)fld->type->size, fld->type->align);
        (void)zeus_buf_push_str(&md, meta);
        append_safec_type_meta(&md, fld->type);
        if (fld->type->kind == TY_STRUCT || fld->type->kind == TY_UNION) {
            append_struct_layout_table(&md, fld->type);
        }
        zeus_buf_free(&decl);
    }

    /* 2. Local variable / parameter */
    if (md.len == 0u) {
        const ZeusVar *v = find_var_in_func(encl, word);
        if (v != NULL && v->type != NULL) {
            ZeusBuf decl;
            zeus_buf_init(&decl);
            zeus_repl_format_type_decl(&decl, v->type, word, false, false);
            (void)zeus_buf_push_u8(&decl, '\0');
            (void)zeus_buf_push_str(&md, "```c\n");
            (void)zeus_buf_push_str(&md, (const char *)decl.data);
            (void)zeus_buf_push_str(&md, ";\n```\n\n");
            char meta[256];
            (void)snprintf(meta, sizeof(meta), "%s: `sizeof` = **%llu** bytes, `alignof` = **%u** bytes",
                           v->is_param ? "Parameter" : "Local variable",
                           (unsigned long long)v->type->size, v->type->align);
            (void)zeus_buf_push_str(&md, meta);
            append_safec_type_meta(&md, v->type);
            const ZeusType *agg = (v->type->kind == TY_PTR && v->type->base != NULL) ? v->type->base : v->type;
            if (agg->kind == TY_STRUCT || agg->kind == TY_UNION) {
                append_struct_layout_table(&md, agg);
            }
            zeus_buf_free(&decl);
        }
    }

    /* 3. Function */
    if (md.len == 0u) {
        const ZeusFunc *fn = find_func_by_name(&doc->prog, word);
        if (fn != NULL && fn->type != NULL) {
            ZeusBuf sig;
            zeus_buf_init(&sig);
            zeus_repl_format_type_name(&sig, fn->type->ret);
            (void)zeus_buf_push_u8(&sig, ' ');
            (void)zeus_buf_push_str(&sig, word);
            (void)zeus_buf_push_u8(&sig, '(');
            if (fn->type->param_count == 0u && !fn->type->is_variadic) {
                (void)zeus_buf_push_str(&sig, "void");
            } else {
                for (uint32_t i = 0u; i < fn->type->param_count; i++) {
                    if (i > 0u) { (void)zeus_buf_push_str(&sig, ", "); }
                    const char *pn = (i < fn->param_count && fn->params[i] != NULL)
                                         ? fn->params[i]->name.ptr
                                         : NULL;
                    zeus_repl_format_type_decl(&sig, fn->type->param_types[i], pn, false, false);
                }
                if (fn->type->is_variadic) {
                    if (fn->type->param_count > 0u) { (void)zeus_buf_push_str(&sig, ", "); }
                    (void)zeus_buf_push_str(&sig, "...");
                }
            }
            (void)zeus_buf_push_str(&sig, ");");
            (void)zeus_buf_push_u8(&sig, '\0');
            (void)zeus_buf_push_str(&md, "```c\n");
            (void)zeus_buf_push_str(&md, (const char *)sig.data);
            (void)zeus_buf_push_str(&md, "\n```");
            if (fn->safec != NULL) {
                if (fn->safec->is_unsafe) { (void)zeus_buf_push_str(&md, "\n\n**Safe C:** `__unsafe`"); }
                if (fn->safec->bounds_proven) { (void)zeus_buf_push_str(&md, "\n\n**Safe C:** `_Bounds_proven`"); }
                if (fn->safec->requires_locks != NULL) { (void)zeus_buf_push_str(&md, "\n\n**Safe C:** `_Requires_lock`"); }
                if (fn->safec->acquires_locks != NULL) { (void)zeus_buf_push_str(&md, "\n\n**Safe C:** `_Acquires_lock`"); }
                if (fn->safec->releases_locks != NULL) { (void)zeus_buf_push_str(&md, "\n\n**Safe C:** `_Releases_lock`"); }
                if (fn->safec->excludes_locks != NULL) { (void)zeus_buf_push_str(&md, "\n\n**Safe C:** `_Excludes`"); }
            }
            append_safec_type_meta(&md, fn->type->ret);
            zeus_buf_free(&sig);
        }
    }

    /* 4. Global variable */
    if (md.len == 0u) {
        const ZeusGlobal *g = find_global_by_name(&doc->prog, word);
        if (g != NULL && g->type != NULL) {
            ZeusBuf decl;
            zeus_buf_init(&decl);
            zeus_repl_format_type_decl(&decl, g->type, word, false, false);
            (void)zeus_buf_push_u8(&decl, '\0');
            (void)zeus_buf_push_str(&md, "```c\n");
            (void)zeus_buf_push_str(&md, (const char *)decl.data);
            (void)zeus_buf_push_str(&md, ";\n```\n\n");
            char meta[256];
            (void)snprintf(meta, sizeof(meta), "Global variable: `sizeof` = **%llu** bytes, `alignof` = **%u** bytes",
                           (unsigned long long)g->type->size, g->type->align);
            (void)zeus_buf_push_str(&md, meta);
            append_safec_type_meta(&md, g->type);
            if (g->type->kind == TY_STRUCT || g->type->kind == TY_UNION) {
                append_struct_layout_table(&md, g->type);
            }
            zeus_buf_free(&decl);
        }
    }

    /* 5. Typedef / struct / union / enum tag */
    if (md.len == 0u) {
        const ZeusTypeDecl *tdecl = find_type_decl_by_name(&doc->prog, word);
        if (tdecl != NULL && tdecl->type != NULL) {
            ZeusBuf tname;
            zeus_buf_init(&tname);
            zeus_repl_format_type_name(&tname, tdecl->type);
            (void)zeus_buf_push_u8(&tname, '\0');
            (void)zeus_buf_push_str(&md, "```c\n");
            if (tdecl->is_typedef) {
                (void)zeus_buf_push_str(&md, "typedef ");
                (void)zeus_buf_push_str(&md, (const char *)tname.data);
                (void)zeus_buf_push_u8(&md, ' ');
                (void)zeus_buf_push_str(&md, word);
                (void)zeus_buf_push_str(&md, ";\n```");
            } else {
                (void)zeus_buf_push_str(&md, (const char *)tname.data);
                (void)zeus_buf_push_str(&md, "\n```");
            }
            if (tdecl->type->kind == TY_STRUCT || tdecl->type->kind == TY_UNION) {
                append_struct_layout_table(&md, tdecl->type);
            } else {
                char meta[128];
                (void)snprintf(meta, sizeof(meta), "\n\n`sizeof` = **%llu** bytes, `alignof` = **%u** bytes",
                               (unsigned long long)tdecl->type->size, tdecl->type->align);
                (void)zeus_buf_push_str(&md, meta);
            }
            zeus_buf_free(&tname);
        }
    }

    /* 6. Enum constant */
    if (md.len == 0u) {
        const ZeusEnumConstDecl *ed = find_enum_const_by_name(&doc->prog, word);
        if (ed != NULL) {
            char ebuf[160];
            (void)snprintf(ebuf, sizeof(ebuf), "```c\nenum { %s = %lld };\n```",
                           word, (long long)ed->value);
            (void)zeus_buf_push_str(&md, ebuf);
        }
    }

    if (md.len == 0u) {
        zeus_buf_free(&md);
        lsp_send_result(id, "null", 4u);
        return;
    }

    ZeusBuf res;
    zeus_buf_init(&res);
    (void)zeus_buf_push_str(&res, "{\"contents\":{\"kind\":\"markdown\",\"value\":");
    (void)zeus_json_buf_strn(&res, (const char *)md.data, md.len);
    (void)zeus_buf_push_str(&res, "}}");
    lsp_send_result(id, (const char *)res.data, res.len);
    zeus_buf_free(&res);
    zeus_buf_free(&md);
}

/* =========================================================================
 * Go-To-Definition, Declaration, References, Rename, Workspace Symbols
 * ========================================================================= */

static void append_location_json(ZeusBuf *res, const char *fs_path,
                                 uint32_t line1, uint32_t col1, uint32_t len) {
    uint32_t ln = line1 > 0u ? (line1 - 1u) : 0u;
    uint32_t ch = col1 > 0u ? (col1 - 1u) : 0u;
    uint32_t end_ch = ch + len;
    ZeusBuf uri;
    zeus_buf_init(&uri);
    fs_path_to_uri(fs_path, &uri);
    (void)zeus_buf_push_str(res, "{\"uri\":");
    (void)zeus_json_buf_strn(res, (const char *)uri.data, uri.len);
    char rbuf[256];
    (void)snprintf(rbuf, sizeof(rbuf),
                   ",\"range\":{\"start\":{\"line\":%u,\"character\":%u},"
                   "\"end\":{\"line\":%u,\"character\":%u}}}",
                   ln, ch, ln, end_ch);
    (void)zeus_buf_push_str(res, rbuf);
    zeus_buf_free(&uri);
}

static void send_location(const ZeusJsonVal *id, const char *fs_path, uint32_t line1, uint32_t col1) {
    ZeusBuf res;
    zeus_buf_init(&res);
    append_location_json(&res, fs_path, line1, col1, 0u);
    lsp_send_result(id, (const char *)res.data, res.len);
    zeus_buf_free(&res);
}

typedef struct CursorSymInfo {
    char word[128];
    uint32_t start_col0;
    uint32_t end_col0;
    const ZeusFunc *encl;
    const ZeusVar *local_var;
    const ZeusField *field;
    const char *owner_tag;
    const ZeusFunc *func;
    const ZeusGlobal *global;
    const ZeusTypeDecl *tdecl;
    const ZeusEnumConstDecl *edecl;
    LspSymKind kind;
    bool is_static;
} CursorSymInfo;

static bool lsp_is_c_keyword(const char *w) {
    static const char *const k_kws[] = {
        "auto", "break", "case", "char", "const", "continue", "default", "do",
        "double", "else", "enum", "extern", "float", "for", "goto", "if",
        "inline", "int", "long", "register", "restrict", "return", "short",
        "signed", "sizeof", "static", "struct", "switch", "typedef", "union",
        "unsigned", "void", "volatile", "while", "_Alignas", "_Alignof",
        "_Atomic", "_Bool", "_Generic", "_Noreturn", "_Static_assert", "_Thread_local",
        "bool", "true", "false", "nullptr", "constexpr", "typeof", "typeof_unqual"
    };
    for (size_t i = 0u; i < ZEUS_ARRAY_LEN(k_kws); i++) {
        if (strcmp(w, k_kws[i]) == 0) { return true; }
    }
    return false;
}

static bool lsp_resolve_cursor_symbol(const LspDoc *doc, uint32_t line0, uint32_t col0,
                                      CursorSymInfo *out) {
    memset(out, 0, sizeof(*out));
    size_t ws = 0u, we = 0u;
    if (!doc_word_at(doc, line0, col0, out->word, sizeof(out->word), &ws, &we)) {
        return false;
    }
    size_t line_start = ws;
    while (line_start > 0u && doc->text[line_start - 1u] != '\n') { line_start--; }
    out->start_col0 = (uint32_t)(ws - line_start);
    out->end_col0 = (uint32_t)(we - line_start);

    out->encl = find_enclosing_func(doc, line0 + 1u);

    const ZeusType *owner = NULL;
    out->field = resolve_member_at_word(doc, out->encl, ws, out->word, &owner, NULL);
    if (out->field != NULL) {
        out->kind = LSP_SK_FIELD;
        if (owner != NULL && owner->tag.ptr != NULL && owner->tag.len > 0u) {
            out->owner_tag = owner->tag.ptr;
        }
        return true;
    }

    out->local_var = find_var_in_func(out->encl, out->word);
    if (out->local_var != NULL) {
        return true;
    }

    out->func = find_func_by_name(&doc->prog, out->word);
    if (out->func != NULL) {
        out->kind = LSP_SK_FUNC;
        out->is_static = out->func->is_static;
        return true;
    }

    out->global = find_global_by_name(&doc->prog, out->word);
    if (out->global != NULL) {
        out->kind = LSP_SK_GLOBAL;
        out->is_static = out->global->is_static;
        return true;
    }

    out->tdecl = find_type_decl_by_name(&doc->prog, out->word);
    if (out->tdecl != NULL) {
        out->kind = LSP_SK_TYPEDEF;
        if (!out->tdecl->is_typedef && out->tdecl->type != NULL) {
            if (out->tdecl->type->kind == TY_STRUCT) { out->kind = LSP_SK_STRUCT; }
            else if (out->tdecl->type->kind == TY_UNION) { out->kind = LSP_SK_UNION; }
            else if (out->tdecl->type->kind == TY_ENUM) { out->kind = LSP_SK_ENUM; }
        }
        return true;
    }

    out->edecl = find_enum_const_by_name(&doc->prog, out->word);
    if (out->edecl != NULL) {
        out->kind = LSP_SK_ENUM_CONST;
        return true;
    }

    /* Unknown in this TU (e.g. cursor in a header file on a symbol defined in a .c file) */
    return !lsp_is_c_keyword(out->word);
}

static void handle_definition(LspServer *srv, const ZeusJsonVal *id, const ZeusJsonVal *params) {
    const ZeusJsonVal *td = zeus_json_obj_get(params, "textDocument");
    const ZeusJsonVal *pos = zeus_json_obj_get(params, "position");
    const char *uri = zeus_json_get_str(td, "uri");
    uint32_t line0 = 0u, col0 = 0u;
    LspDoc *doc = lsp_find_doc(srv, uri);
    if (doc == NULL || !doc->parsed || !lsp_parse_pos(pos, &line0, &col0)) {
        lsp_send_result(id, "null", 4u);
        return;
    }

    /* 1. #include header jump */
    char inc_name[512];
    bool angled = false;
    if (doc_include_at_line(doc, line0, inc_name, sizeof(inc_name), &angled)) {
        char *resolved = resolve_include_path(srv, doc, inc_name, angled);
        if (resolved != NULL) {
            send_location(id, resolved, 1u, 1u);
            free(resolved);
            return;
        }
    }

    CursorSymInfo sym;
    if (!lsp_resolve_cursor_symbol(doc, line0, col0, &sym)) {
        lsp_send_result(id, "null", 4u);
        return;
    }

    /* 2. Struct/union field */
    if (sym.field != NULL && sym.field->loc.filename != NULL && sym.field->loc.line > 0u) {
        send_location(id, sym.field->loc.filename, sym.field->loc.line, sym.field->loc.col);
        return;
    }

    /* 3. Local variable / parameter */
    if (sym.local_var != NULL && sym.local_var->loc.filename != NULL && sym.local_var->loc.line > 0u) {
        send_location(id, sym.local_var->loc.filename, sym.local_var->loc.line, sym.local_var->loc.col);
        return;
    }

    /* 4. Function (prefer real cross-TU definition when local AST only saw a prototype) */
    if (sym.func != NULL) {
        if (sym.func->is_defined && sym.func->loc.filename != NULL && sym.func->loc.line > 0u) {
            send_location(id, sym.func->loc.filename, sym.func->loc.line, sym.func->loc.col);
            return;
        }
        lsp_ensure_workspace_indexed(srv);
        LspIndexLoc xloc;
        if (lsp_index_find_def(&srv->index, sym.word, NULL, LSP_SK_FUNC, true, &xloc) && xloc.is_def) {
            send_location(id, xloc.fs_path, xloc.line, xloc.col);
            return;
        }
        if (sym.func->loc.filename != NULL && sym.func->loc.line > 0u) {
            send_location(id, sym.func->loc.filename, sym.func->loc.line, sym.func->loc.col);
            return;
        }
    }

    /* 5. Global variable (prefer cross-TU definition over extern declaration) */
    if (sym.global != NULL) {
        if ((sym.global->is_defined || !sym.global->is_extern) &&
            sym.global->loc.filename != NULL && sym.global->loc.line > 0u) {
            send_location(id, sym.global->loc.filename, sym.global->loc.line, sym.global->loc.col);
            return;
        }
        lsp_ensure_workspace_indexed(srv);
        LspIndexLoc xloc;
        if (lsp_index_find_def(&srv->index, sym.word, NULL, LSP_SK_GLOBAL, true, &xloc) && xloc.is_def) {
            send_location(id, xloc.fs_path, xloc.line, xloc.col);
            return;
        }
        if (sym.global->loc.filename != NULL && sym.global->loc.line > 0u) {
            send_location(id, sym.global->loc.filename, sym.global->loc.line, sym.global->loc.col);
            return;
        }
    }

    /* 6. Typedef / struct / union / enum tag */
    if (sym.tdecl != NULL) {
        bool complete = sym.tdecl->is_typedef || (sym.tdecl->type != NULL && sym.tdecl->type->is_complete);
        if (complete && sym.tdecl->loc.filename != NULL && sym.tdecl->loc.line > 0u) {
            send_location(id, sym.tdecl->loc.filename, sym.tdecl->loc.line, sym.tdecl->loc.col);
            return;
        }
        lsp_ensure_workspace_indexed(srv);
        LspIndexLoc xloc;
        if (lsp_index_find_def(&srv->index, sym.word, NULL, sym.kind, true, &xloc) && xloc.is_def) {
            send_location(id, xloc.fs_path, xloc.line, xloc.col);
            return;
        }
        if (sym.tdecl->loc.filename != NULL && sym.tdecl->loc.line > 0u) {
            send_location(id, sym.tdecl->loc.filename, sym.tdecl->loc.line, sym.tdecl->loc.col);
            return;
        }
    }

    /* 7. Enum constant */
    if (sym.edecl != NULL && sym.edecl->loc.filename != NULL && sym.edecl->loc.line > 0u) {
        send_location(id, sym.edecl->loc.filename, sym.edecl->loc.line, sym.edecl->loc.col);
        return;
    }

    /* 8. Cross-TU workspace fallback */
    lsp_ensure_workspace_indexed(srv);
    LspIndexLoc xloc;
    if (lsp_index_find_def(&srv->index, sym.word, sym.owner_tag, sym.kind, true, &xloc)) {
        send_location(id, xloc.fs_path, xloc.line, xloc.col);
        return;
    }

    lsp_send_result(id, "null", 4u);
}

static void handle_declaration(LspServer *srv, const ZeusJsonVal *id, const ZeusJsonVal *params) {
    const ZeusJsonVal *td = zeus_json_obj_get(params, "textDocument");
    const ZeusJsonVal *pos = zeus_json_obj_get(params, "position");
    const char *uri = zeus_json_get_str(td, "uri");
    uint32_t line0 = 0u, col0 = 0u;
    LspDoc *doc = lsp_find_doc(srv, uri);
    if (doc == NULL || !doc->parsed || !lsp_parse_pos(pos, &line0, &col0)) {
        lsp_send_result(id, "null", 4u);
        return;
    }

    CursorSymInfo sym;
    if (!lsp_resolve_cursor_symbol(doc, line0, col0, &sym)) {
        lsp_send_result(id, "null", 4u);
        return;
    }
    if (sym.local_var != NULL && sym.local_var->loc.filename != NULL && sym.local_var->loc.line > 0u) {
        send_location(id, sym.local_var->loc.filename, sym.local_var->loc.line, sym.local_var->loc.col);
        return;
    }
    if (sym.field != NULL && sym.field->loc.filename != NULL && sym.field->loc.line > 0u) {
        send_location(id, sym.field->loc.filename, sym.field->loc.line, sym.field->loc.col);
        return;
    }

    /* Prefer header / non-defining declaration across workspace, falling back to definition */
    lsp_ensure_workspace_indexed(srv);
    LspIndexLoc xloc;
    if (lsp_index_find_def(&srv->index, sym.word, sym.owner_tag, sym.kind, false, &xloc)) {
        send_location(id, xloc.fs_path, xloc.line, xloc.col);
        return;
    }
    if (sym.func != NULL && sym.func->loc.filename != NULL && sym.func->loc.line > 0u) {
        send_location(id, sym.func->loc.filename, sym.func->loc.line, sym.func->loc.col);
        return;
    }
    if (sym.global != NULL && sym.global->loc.filename != NULL && sym.global->loc.line > 0u) {
        send_location(id, sym.global->loc.filename, sym.global->loc.line, sym.global->loc.col);
        return;
    }
    if (sym.tdecl != NULL && sym.tdecl->loc.filename != NULL && sym.tdecl->loc.line > 0u) {
        send_location(id, sym.tdecl->loc.filename, sym.tdecl->loc.line, sym.tdecl->loc.col);
        return;
    }
    lsp_send_result(id, "null", 4u);
}

static size_t collect_symbol_refs(LspServer *srv, const LspDoc *doc, const CursorSymInfo *sym,
                                  bool include_decl, LspIndexLoc *out_locs, size_t max_locs) {
    if (sym->local_var != NULL && sym->encl != NULL) {
        return lsp_collect_local_refs(sym->encl, sym->local_var, include_decl, out_locs, max_locs);
    }
    lsp_ensure_workspace_indexed(srv);
    const char *only_tu = sym->is_static ? doc->fs_path : NULL;
    return lsp_index_find_refs(&srv->index, sym->word, sym->owner_tag, sym->kind,
                               only_tu, include_decl, out_locs, max_locs);
}

static void handle_references(LspServer *srv, const ZeusJsonVal *id, const ZeusJsonVal *params) {
    const ZeusJsonVal *td = zeus_json_obj_get(params, "textDocument");
    const ZeusJsonVal *pos = zeus_json_obj_get(params, "position");
    const ZeusJsonVal *ctx = zeus_json_obj_get(params, "context");
    const char *uri = zeus_json_get_str(td, "uri");
    uint32_t line0 = 0u, col0 = 0u;
    LspDoc *doc = lsp_find_doc(srv, uri);
    if (doc == NULL || !doc->parsed || !lsp_parse_pos(pos, &line0, &col0)) {
        lsp_send_result(id, "[]", 2u);
        return;
    }
    bool include_decl = true;
    if (ctx != NULL && ctx->kind == ZEUS_JSON_OBJECT) {
        const ZeusJsonVal *inc = zeus_json_obj_get(ctx, "includeDeclaration");
        if (inc != NULL && inc->kind == ZEUS_JSON_BOOL) {
            include_decl = inc->bval;
        }
    }

    CursorSymInfo sym;
    if (!lsp_resolve_cursor_symbol(doc, line0, col0, &sym)) {
        lsp_send_result(id, "[]", 2u);
        return;
    }

    enum { MAX_REFS = 4096 };
    LspIndexLoc *locs = (LspIndexLoc *)malloc(MAX_REFS * sizeof(LspIndexLoc));
    if (locs == NULL) {
        lsp_send_result(id, "[]", 2u);
        return;
    }
    size_t n = collect_symbol_refs(srv, doc, &sym, include_decl, locs, MAX_REFS);

    ZeusBuf res;
    zeus_buf_init(&res);
    (void)zeus_buf_push_u8(&res, '[');
    for (size_t i = 0u; i < n; i++) {
        if (i > 0u) { (void)zeus_buf_push_u8(&res, ','); }
        append_location_json(&res, locs[i].fs_path, locs[i].line, locs[i].col, locs[i].len);
    }
    (void)zeus_buf_push_u8(&res, ']');
    lsp_send_result(id, (const char *)res.data, res.len);
    zeus_buf_free(&res);
    free(locs);
}

static bool lsp_is_valid_ident(const char *s) {
    if (s == NULL || s[0] == '\0' || !is_ident_start(s[0])) { return false; }
    for (const char *p = s + 1; *p != '\0'; p++) {
        if (!is_ident_char(*p)) { return false; }
    }
    return !lsp_is_c_keyword(s);
}

static void handle_prepare_rename(LspServer *srv, const ZeusJsonVal *id, const ZeusJsonVal *params) {
    const ZeusJsonVal *td = zeus_json_obj_get(params, "textDocument");
    const ZeusJsonVal *pos = zeus_json_obj_get(params, "position");
    const char *uri = zeus_json_get_str(td, "uri");
    uint32_t line0 = 0u, col0 = 0u;
    LspDoc *doc = lsp_find_doc(srv, uri);
    if (doc == NULL || !doc->parsed || !lsp_parse_pos(pos, &line0, &col0)) {
        lsp_send_result(id, "null", 4u);
        return;
    }

    CursorSymInfo sym;
    if (!lsp_resolve_cursor_symbol(doc, line0, col0, &sym) || !lsp_is_valid_ident(sym.word)) {
        lsp_send_result(id, "null", 4u);
        return;
    }

    ZeusBuf res;
    zeus_buf_init(&res);
    char rbuf[256];
    (void)snprintf(rbuf, sizeof(rbuf),
                   "{\"range\":{\"start\":{\"line\":%u,\"character\":%u},"
                   "\"end\":{\"line\":%u,\"character\":%u}},\"placeholder\":",
                   line0, sym.start_col0, line0, sym.end_col0);
    (void)zeus_buf_push_str(&res, rbuf);
    (void)zeus_json_buf_str(&res, sym.word);
    (void)zeus_buf_push_u8(&res, '}');
    lsp_send_result(id, (const char *)res.data, res.len);
    zeus_buf_free(&res);
}

static int cmp_idx_loc_by_file(const void *a, const void *b) {
    const LspIndexLoc *la = (const LspIndexLoc *)a;
    const LspIndexLoc *lb = (const LspIndexLoc *)b;
    int c = strcmp(la->fs_path, lb->fs_path);
    if (c != 0) { return c; }
    if (la->line != lb->line) { return la->line < lb->line ? -1 : 1; }
    return (la->col < lb->col) ? -1 : (la->col > lb->col ? 1 : 0);
}

static void handle_rename(LspServer *srv, const ZeusJsonVal *id, const ZeusJsonVal *params) {
    const ZeusJsonVal *td = zeus_json_obj_get(params, "textDocument");
    const ZeusJsonVal *pos = zeus_json_obj_get(params, "position");
    const char *uri = zeus_json_get_str(td, "uri");
    const char *new_name = zeus_json_get_str(params, "newName");
    uint32_t line0 = 0u, col0 = 0u;
    LspDoc *doc = lsp_find_doc(srv, uri);
    if (doc == NULL || !doc->parsed || !lsp_parse_pos(pos, &line0, &col0) ||
        !lsp_is_valid_ident(new_name)) {
        lsp_send_result(id, "null", 4u);
        return;
    }

    CursorSymInfo sym;
    if (!lsp_resolve_cursor_symbol(doc, line0, col0, &sym) || !lsp_is_valid_ident(sym.word)) {
        lsp_send_result(id, "null", 4u);
        return;
    }

    enum { MAX_EDITS = 4096 };
    LspIndexLoc *locs = (LspIndexLoc *)malloc(MAX_EDITS * sizeof(LspIndexLoc));
    if (locs == NULL) {
        lsp_send_result(id, "null", 4u);
        return;
    }
    size_t n = collect_symbol_refs(srv, doc, &sym, true, locs, MAX_EDITS);
    if (n == 0u) {
        free(locs);
        lsp_send_result(id, "null", 4u);
        return;
    }
    qsort(locs, n, sizeof(LspIndexLoc), cmp_idx_loc_by_file);

    ZeusBuf res;
    zeus_buf_init(&res);
    (void)zeus_buf_push_str(&res, "{\"changes\":{");
    size_t i = 0u;
    bool first_file = true;
    while (i < n) {
        const char *fpath = locs[i].fs_path;
        if (!first_file) { (void)zeus_buf_push_u8(&res, ','); }
        first_file = false;
        ZeusBuf furi;
        zeus_buf_init(&furi);
        fs_path_to_uri(fpath, &furi);
        (void)zeus_json_buf_strn(&res, (const char *)furi.data, furi.len);
        zeus_buf_free(&furi);
        (void)zeus_buf_push_str(&res, ":[");
        bool first_edit = true;
        while (i < n && strcmp(locs[i].fs_path, fpath) == 0) {
            if (!first_edit) { (void)zeus_buf_push_u8(&res, ','); }
            first_edit = false;
            uint32_t ln = locs[i].line > 0u ? (locs[i].line - 1u) : 0u;
            uint32_t ch = locs[i].col > 0u ? (locs[i].col - 1u) : 0u;
            uint32_t end_ch = ch + (locs[i].len > 0u ? locs[i].len : (uint32_t)strlen(sym.word));
            char ebuf[256];
            (void)snprintf(ebuf, sizeof(ebuf),
                           "{\"range\":{\"start\":{\"line\":%u,\"character\":%u},"
                           "\"end\":{\"line\":%u,\"character\":%u}},\"newText\":",
                           ln, ch, ln, end_ch);
            (void)zeus_buf_push_str(&res, ebuf);
            (void)zeus_json_buf_str(&res, new_name);
            (void)zeus_buf_push_u8(&res, '}');
            i++;
        }
        (void)zeus_buf_push_u8(&res, ']');
    }
    (void)zeus_buf_push_str(&res, "}}");
    lsp_send_result(id, (const char *)res.data, res.len);
    zeus_buf_free(&res);
    free(locs);
}

static int sym_kind_to_lsp(LspSymKind k) {
    switch (k) {
        case LSP_SK_FUNC:       return 12; /* Function */
        case LSP_SK_GLOBAL:     return 13; /* Variable */
        case LSP_SK_STRUCT:     return 23; /* Struct */
        case LSP_SK_UNION:      return 23; /* Struct */
        case LSP_SK_ENUM:       return 10; /* Enum */
        case LSP_SK_TYPEDEF:    return 26; /* TypeParameter */
        case LSP_SK_FIELD:      return 8;  /* Field */
        case LSP_SK_ENUM_CONST: return 22; /* EnumMember */
    }
    return 13;
}

static void handle_workspace_symbol(LspServer *srv, const ZeusJsonVal *id, const ZeusJsonVal *params) {
    const char *query = zeus_json_get_str(params, "query");
    if (query == NULL) { query = ""; }
    lsp_ensure_workspace_indexed(srv);

    enum { MAX_WSYMS = 256 };
    LspIndexSym *syms = (LspIndexSym *)malloc(MAX_WSYMS * sizeof(LspIndexSym));
    if (syms == NULL) {
        lsp_send_result(id, "[]", 2u);
        return;
    }
    size_t n = lsp_index_search_symbols(&srv->index, query, syms, MAX_WSYMS);

    ZeusBuf res;
    zeus_buf_init(&res);
    (void)zeus_buf_push_u8(&res, '[');
    for (size_t i = 0u; i < n; i++) {
        if (i > 0u) { (void)zeus_buf_push_u8(&res, ','); }
        (void)zeus_buf_push_str(&res, "{\"name\":");
        (void)zeus_json_buf_str(&res, syms[i].name);
        char kbuf[32];
        (void)snprintf(kbuf, sizeof(kbuf), ",\"kind\":%d,", sym_kind_to_lsp(syms[i].kind));
        (void)zeus_buf_push_str(&res, kbuf);
        if (syms[i].owner_tag != NULL && syms[i].owner_tag[0] != '\0') {
            (void)zeus_buf_push_str(&res, "\"containerName\":");
            (void)zeus_json_buf_str(&res, syms[i].owner_tag);
            (void)zeus_buf_push_u8(&res, ',');
        }
        (void)zeus_buf_push_str(&res, "\"location\":");
        append_location_json(&res, syms[i].fs_path, syms[i].line, syms[i].col, syms[i].len);
        (void)zeus_buf_push_u8(&res, '}');
    }
    (void)zeus_buf_push_u8(&res, ']');
    lsp_send_result(id, (const char *)res.data, res.len);
    zeus_buf_free(&res);
    free(syms);
}

/* =========================================================================
 * Document Symbols
 * ========================================================================= */

static void push_doc_symbol(ZeusBuf *b, bool *first, const char *name, int kind,
                            uint32_t line1, uint32_t col1, const ZeusType *children_agg) {
    if (name == NULL || name[0] == '\0') { return; }
    if (!*first) { (void)zeus_buf_push_u8(b, ','); }
    *first = false;
    uint32_t ln = line1 > 0u ? (line1 - 1u) : 0u;
    uint32_t ch = col1 > 0u ? (col1 - 1u) : 0u;
    uint32_t end_ch = ch + (uint32_t)strlen(name);
    (void)zeus_buf_push_str(b, "{\"name\":");
    (void)zeus_json_buf_str(b, name);
    char rbuf[384];
    (void)snprintf(rbuf, sizeof(rbuf),
                   ",\"kind\":%d,"
                   "\"range\":{\"start\":{\"line\":%u,\"character\":%u},"
                   "\"end\":{\"line\":%u,\"character\":%u}},"
                   "\"selectionRange\":{\"start\":{\"line\":%u,\"character\":%u},"
                   "\"end\":{\"line\":%u,\"character\":%u}}",
                   kind, ln, ch, ln, end_ch, ln, ch, ln, end_ch);
    (void)zeus_buf_push_str(b, rbuf);
    if (children_agg != NULL &&
        (children_agg->kind == TY_STRUCT || children_agg->kind == TY_UNION) &&
        children_agg->fields != NULL) {
        (void)zeus_buf_push_str(b, ",\"children\":[");
        bool cf = true;
        for (const ZeusField *f = children_agg->fields; f != NULL; f = f->next) {
            if (f->name.ptr == NULL || f->name.len == 0u) { continue; }
            push_doc_symbol(b, &cf, f->name.ptr, 8, f->loc.line > 0u ? f->loc.line : line1,
                            f->loc.col > 0u ? f->loc.col : 1u, NULL);
        }
        (void)zeus_buf_push_u8(b, ']');
    }
    (void)zeus_buf_push_u8(b, '}');
}

static void handle_document_symbol(LspServer *srv, const ZeusJsonVal *id, const ZeusJsonVal *params) {
    const ZeusJsonVal *td = zeus_json_obj_get(params, "textDocument");
    const char *uri = zeus_json_get_str(td, "uri");
    LspDoc *doc = lsp_find_doc(srv, uri);
    if (doc == NULL || !doc->parsed) {
        lsp_send_result(id, "[]", 2u);
        return;
    }

    ZeusBuf b;
    zeus_buf_init(&b);
    (void)zeus_buf_push_u8(&b, '[');
    bool first = true;

    for (const ZeusTypeDecl *tdecl = doc->prog.type_decls; tdecl != NULL; tdecl = tdecl->next) {
        if (tdecl->loc.filename == NULL || !paths_match_doc(tdecl->loc.filename, doc->fs_path)) {
            continue;
        }
        int kind = 26; /* TypeParameter / typedef */
        const ZeusType *children = NULL;
        if (!tdecl->is_typedef && tdecl->type != NULL) {
            if (tdecl->type->kind == TY_STRUCT || tdecl->type->kind == TY_UNION) {
                kind = 23; /* Struct */
                children = tdecl->type;
            } else if (tdecl->type->kind == TY_ENUM) {
                kind = 10; /* Enum */
            }
        }
        push_doc_symbol(&b, &first, tdecl->name.ptr, kind, tdecl->loc.line, tdecl->loc.col, children);
    }

    for (const ZeusGlobal *g = doc->prog.globals; g != NULL; g = g->next) {
        if (g->loc.filename == NULL || !paths_match_doc(g->loc.filename, doc->fs_path)) {
            continue;
        }
        if (g->name.ptr != NULL && strncmp(g->name.ptr, "__zeus_", 7u) == 0) { continue; }
        push_doc_symbol(&b, &first, g->name.ptr, 13, g->loc.line, g->loc.col, NULL);
    }

    for (const ZeusFunc *fn = doc->prog.funcs; fn != NULL; fn = fn->next) {
        if (fn->loc.filename == NULL || !paths_match_doc(fn->loc.filename, doc->fs_path)) {
            continue;
        }
        if (fn->name.ptr != NULL && strncmp(fn->name.ptr, "__zeus_", 7u) == 0) { continue; }
        push_doc_symbol(&b, &first, fn->name.ptr, 12, fn->loc.line, fn->loc.col, NULL);
    }

    (void)zeus_buf_push_u8(&b, ']');
    lsp_send_result(id, (const char *)b.data, b.len);
    zeus_buf_free(&b);
}

/* =========================================================================
 * Completions (v. / p-> fields, #include headers, scope symbols & keywords)
 * ========================================================================= */

typedef struct CompSet {
    ZeusBuf buf;
#define LSP_MAX_COMPLETIONS 512u
#define LSP_COMP_HT_CAP 1024u

    char *seen_ht[LSP_COMP_HT_CAP];
    size_t seen_count;
} CompSet;

static uint32_t lsp_str_hash(const char *s) {
    uint32_t h = UINT32_C(2166136261);
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
        h ^= (uint32_t)*p;
        h *= UINT32_C(16777619);
    }
    return h;
}

static void comp_set_init(CompSet *cs) {
    zeus_buf_init(&cs->buf);
    (void)zeus_buf_push_u8(&cs->buf, '[');
    memset(cs->seen_ht, 0, sizeof(cs->seen_ht));
    cs->seen_count = 0u;
}

static void comp_set_free(CompSet *cs) {
    for (size_t i = 0u; i < LSP_COMP_HT_CAP; i++) { free(cs->seen_ht[i]); }
    zeus_buf_free(&cs->buf);
}

static void comp_set_add(CompSet *cs, const char *label, int kind, const char *detail,
                         const char *prefix) {
    if (label == NULL || label[0] == '\0' || cs->seen_count >= LSP_MAX_COMPLETIONS) { return; }
    if (prefix != NULL && prefix[0] != '\0') {
        size_t plen = strlen(prefix);
        if (strncmp(label, prefix, plen) != 0) { return; }
    }
    uint32_t mask = LSP_COMP_HT_CAP - 1u;
    uint32_t slot = lsp_str_hash(label) & mask;
    for (uint32_t probe = 0u; probe < LSP_COMP_HT_CAP; probe++) {
        uint32_t idx = (slot + probe) & mask;
        if (cs->seen_ht[idx] == NULL) {
            char *dup = lsp_strdup(label);
            if (dup == NULL) { return; }
            cs->seen_ht[idx] = dup;
            cs->seen_count++;
            break;
        }
        if (strcmp(cs->seen_ht[idx], label) == 0) { return; }
    }

    if (cs->seen_count > 1u) { (void)zeus_buf_push_u8(&cs->buf, ','); }
    (void)zeus_buf_push_str(&cs->buf, "{\"label\":");
    (void)zeus_json_buf_str(&cs->buf, label);
    char kbuf[32];
    (void)snprintf(kbuf, sizeof(kbuf), ",\"kind\":%d", kind);
    (void)zeus_buf_push_str(&cs->buf, kbuf);
    if (detail != NULL && detail[0] != '\0') {
        (void)zeus_buf_push_str(&cs->buf, ",\"detail\":");
        (void)zeus_json_buf_str(&cs->buf, detail);
    }
    (void)zeus_buf_push_u8(&cs->buf, '}');
}

static void scan_dir_headers(CompSet *cs, const char *dir, const char *prefix) {
    if (dir == NULL || dir[0] == '\0') { return; }
#if defined(_WIN32)
    char pattern[1024];
    (void)snprintf(pattern, sizeof(pattern), "%s\\*.h", dir);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pattern, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            comp_set_add(cs, fd.cFileName, 17, "header", prefix);
        } while (FindNextFileA(h, &fd) && cs->seen_count < 128u);
        FindClose(h);
    }
#else
    DIR *dp = opendir(dir);
    if (dp == NULL) { return; }
    struct dirent *ent = NULL;
    while ((ent = readdir(dp)) != NULL && cs->seen_count < 128u) {
        size_t n = strlen(ent->d_name);
        if (n > 2u && strcmp(ent->d_name + n - 2u, ".h") == 0) {
            comp_set_add(cs, ent->d_name, 17, "header", prefix);
        }
    }
    closedir(dp);
#endif
}

static void handle_completion(LspServer *srv, const ZeusJsonVal *id, const ZeusJsonVal *params) {
    const ZeusJsonVal *td = zeus_json_obj_get(params, "textDocument");
    const ZeusJsonVal *pos = zeus_json_obj_get(params, "position");
    const char *uri = zeus_json_get_str(td, "uri");
    uint32_t line0 = 0u, col0 = 0u;
    LspDoc *doc = lsp_find_doc(srv, uri);
    if (doc == NULL || !doc->parsed || !lsp_parse_pos(pos, &line0, &col0)) {
        lsp_send_result(id, "[]", 2u);
        return;
    }

    size_t off = 0u;
    if (!doc_line_col_to_offset(doc, line0, col0, &off)) {
        lsp_send_result(id, "[]", 2u);
        return;
    }

    /* Extract line start */
    size_t line_start = off;
    while (line_start > 0u && doc->text[line_start - 1u] != '\n') { line_start--; }

    CompSet cs;
    comp_set_init(&cs);

    /* 1. #include completion */
    {
        const char *lp = doc->text + line_start;
        const char *le = doc->text + off;
        while (lp < le && (*lp == ' ' || *lp == '\t')) { lp++; }
        if (lp < le && *lp == '#') {
            lp++;
            while (lp < le && (*lp == ' ' || *lp == '\t')) { lp++; }
            if ((size_t)(le - lp) >= 7u && memcmp(lp, "include", 7u) == 0) {
                lp += 7u;
                while (lp < le && (*lp == ' ' || *lp == '\t')) { lp++; }
                if (lp < le && (*lp == '"' || *lp == '<')) {
                    bool angled = (*lp == '<');
                    lp++;
                    char pref[256];
                    size_t plen = (size_t)(le - lp);
                    if (plen >= sizeof(pref)) { plen = sizeof(pref) - 1u; }
                    memcpy(pref, lp, plen);
                    pref[plen] = '\0';
                    if (!angled && doc->fs_path != NULL) {
                        char *ddir = path_dirname(doc->fs_path);
                        scan_dir_headers(&cs, ddir, pref);
                        free(ddir);
                    }
                    for (size_t i = 0u; i < srv->inc_count; i++) {
                        scan_dir_headers(&cs, srv->inc_dirs[i], pref);
                    }
                    for (size_t i = 0u; i < srv->sys_count; i++) {
                        scan_dir_headers(&cs, srv->sys_dirs[i], pref);
                    }
                    (void)zeus_buf_push_u8(&cs.buf, ']');
                    lsp_send_result(id, (const char *)cs.buf.data, cs.buf.len);
                    comp_set_free(&cs);
                    return;
                }
            }
        }
    }

    /* Identifier prefix right before cursor */
    size_t pref_start = off;
    while (pref_start > line_start && is_ident_char(doc->text[pref_start - 1u])) {
        pref_start--;
    }
    char prefix[128];
    size_t plen = off - pref_start;
    if (plen >= sizeof(prefix)) { plen = sizeof(prefix) - 1u; }
    memcpy(prefix, doc->text + pref_start, plen);
    prefix[plen] = '\0';

    const ZeusFunc *encl = find_enclosing_func(doc, line0 + 1u);

    /* 2. Struct/union member completion after '.' or '->' */
    {
        size_t p = pref_start;
        while (p > line_start && (doc->text[p - 1u] == ' ' || doc->text[p - 1u] == '\t')) { p--; }
        bool is_member = false;
        bool is_arrow = false;
        size_t op_pos = 0u;
        if (p >= line_start + 1u && doc->text[p - 1u] == '.') {
            is_member = true;
            op_pos = p - 1u;
        } else if (p >= line_start + 2u && doc->text[p - 1u] == '>' && doc->text[p - 2u] == '-') {
            is_member = true;
            is_arrow = true;
            op_pos = p - 2u;
        }
        if (is_member) {
            const ZeusType *agg = resolve_expr_type_before_dot(doc, encl, op_pos, is_arrow);
            if (agg != NULL) {
                for (const ZeusField *f = agg->fields; f != NULL; f = f->next) {
                    if (f->name.ptr == NULL || f->name.len == 0u) { continue; }
                    ZeusBuf det;
                    zeus_buf_init(&det);
                    zeus_repl_format_type_name(&det, f->type);
                    char obuf[64];
                    (void)snprintf(obuf, sizeof(obuf), " (+%lluB)", (unsigned long long)f->offset);
                    (void)zeus_buf_push_str(&det, obuf);
                    (void)zeus_buf_push_u8(&det, '\0');
                    comp_set_add(&cs, f->name.ptr, 5, (const char *)det.data, prefix);
                    zeus_buf_free(&det);
                }
            }
            (void)zeus_buf_push_u8(&cs.buf, ']');
            lsp_send_result(id, (const char *)cs.buf.data, cs.buf.len);
            comp_set_free(&cs);
            return;
        }
    }

    /* 3. General in-scope identifiers, functions, globals, typedefs/tags, macros, keywords */
    if (encl != NULL) {
        for (uint32_t i = 0u; i < encl->param_count; i++) {
            if (encl->params[i] != NULL && encl->params[i]->name.ptr != NULL) {
                ZeusBuf det;
                zeus_buf_init(&det);
                zeus_repl_format_type_name(&det, encl->params[i]->type);
                (void)zeus_buf_push_u8(&det, '\0');
                comp_set_add(&cs, encl->params[i]->name.ptr, 6, (const char *)det.data, prefix);
                zeus_buf_free(&det);
            }
        }
        for (const ZeusVar *v = encl->locals_head; v != NULL; v = v->next_local) {
            if (v->name.ptr != NULL) {
                ZeusBuf det;
                zeus_buf_init(&det);
                zeus_repl_format_type_name(&det, v->type);
                (void)zeus_buf_push_u8(&det, '\0');
                comp_set_add(&cs, v->name.ptr, 6, (const char *)det.data, prefix);
                zeus_buf_free(&det);
            }
        }
    }
    for (const ZeusGlobal *g = doc->prog.globals; g != NULL; g = g->next) {
        if (g->name.ptr != NULL && strncmp(g->name.ptr, "__zeus_", 7u) != 0) {
            ZeusBuf det;
            zeus_buf_init(&det);
            zeus_repl_format_type_name(&det, g->type);
            (void)zeus_buf_push_u8(&det, '\0');
            comp_set_add(&cs, g->name.ptr, 6, (const char *)det.data, prefix);
            zeus_buf_free(&det);
        }
    }
    for (const ZeusFunc *fn = doc->prog.funcs; fn != NULL; fn = fn->next) {
        if (fn->name.ptr != NULL && strncmp(fn->name.ptr, "__builtin_", 10u) != 0 &&
            strncmp(fn->name.ptr, "__zeus_", 7u) != 0) {
            ZeusBuf det;
            zeus_buf_init(&det);
            zeus_repl_format_type_name(&det, fn->type != NULL ? fn->type->ret : NULL);
            (void)zeus_buf_push_str(&det, " (...)");
            (void)zeus_buf_push_u8(&det, '\0');
            comp_set_add(&cs, fn->name.ptr, 3, (const char *)det.data, prefix);
            zeus_buf_free(&det);
        }
    }
    for (const ZeusTypeDecl *tdecl = doc->prog.type_decls; tdecl != NULL; tdecl = tdecl->next) {
        if (tdecl->name.ptr != NULL) {
            comp_set_add(&cs, tdecl->name.ptr, tdecl->is_typedef ? 7 : 22,
                         tdecl->is_typedef ? "typedef" : "type", prefix);
        }
    }
    for (const ZeusEnumConstDecl *ed = doc->prog.enum_decls; ed != NULL; ed = ed->next) {
        if (ed->name.ptr != NULL) {
            comp_set_add(&cs, ed->name.ptr, 20, "enumerator", prefix);
        }
    }
    /* Scan #define macros directly in document text */
    for (size_t i = 0u; i < doc->len; ) {
        size_t ls = i;
        while (i < doc->len && doc->text[i] != '\n') { i++; }
        size_t le = i;
        if (i < doc->len) { i++; }
        const char *p = doc->text + ls;
        const char *e = doc->text + le;
        while (p < e && (*p == ' ' || *p == '\t')) { p++; }
        if (p < e && *p == '#') {
            p++;
            while (p < e && (*p == ' ' || *p == '\t')) { p++; }
            if ((size_t)(e - p) >= 6u && memcmp(p, "define", 6u) == 0) {
                p += 6u;
                while (p < e && (*p == ' ' || *p == '\t')) { p++; }
                if (p < e && is_ident_start(*p)) {
                    const char *ms = p;
                    while (p < e && is_ident_char(*p)) { p++; }
                    size_t ml = (size_t)(p - ms);
                    if (ml > 0u && ml < 128u) {
                        char mname[128];
                        memcpy(mname, ms, ml);
                        mname[ml] = '\0';
                        comp_set_add(&cs, mname, 21, "macro", prefix);
                    }
                }
            }
        }
    }

    static const char *const k_c11_kws[] = {
        "auto", "break", "case", "char", "const", "continue", "default", "do",
        "double", "else", "enum", "extern", "float", "for", "goto", "if",
        "inline", "int", "long", "register", "restrict", "return", "short",
        "signed", "sizeof", "static", "struct", "switch", "typedef", "union",
        "unsigned", "void", "volatile", "while", "_Alignas", "_Alignof",
        "_Atomic", "_Bool", "_Generic", "_Noreturn", "_Static_assert", "_Thread_local"
    };
    for (size_t i = 0u; i < ZEUS_ARRAY_LEN(k_c11_kws); i++) {
        comp_set_add(&cs, k_c11_kws[i], 14, "keyword", prefix);
    }
    if (srv->c23_mode) {
        static const char *const k_c23_kws[] = {
            "bool", "true", "false", "nullptr", "constexpr", "typeof", "typeof_unqual",
            "static_assert", "thread_local", "alignas", "alignof"
        };
        for (size_t i = 0u; i < ZEUS_ARRAY_LEN(k_c23_kws); i++) {
            comp_set_add(&cs, k_c23_kws[i], 14, "c23 keyword", prefix);
        }
    }
    if ((srv->safec_flags & ZEUS_SAFEC_ENABLE) != 0u) {
        static const char *const k_sc_kws[] = {
            "_Nonnull", "_Nullable", "_Owned", "_Single", "_Counted_by", "_Sized_by",
            "_Indexable", "_Null_terminated", "__unsafe", "_Requires_lock", "_Acquires_lock",
            "_Releases_lock"
        };
        for (size_t i = 0u; i < ZEUS_ARRAY_LEN(k_sc_kws); i++) {
            comp_set_add(&cs, k_sc_kws[i], 14, "Safe C", prefix);
        }
    }

    (void)zeus_buf_push_u8(&cs.buf, ']');
    lsp_send_result(id, (const char *)cs.buf.data, cs.buf.len);
    comp_set_free(&cs);
}

/* =========================================================================
 * JSON-RPC Dispatch & Main Entry Point
 * ========================================================================= */

static void lsp_send_error(const ZeusJsonVal *id, int code, const char *message) {
    if (id == NULL) { return; }
    ZeusBuf b;
    zeus_buf_init(&b);
    (void)zeus_buf_push_str(&b, "{\"jsonrpc\":\"2.0\",\"id\":");
    (void)zeus_json_buf_val(&b, id);
    char cbuf[64];
    (void)snprintf(cbuf, sizeof(cbuf), ",\"error\":{\"code\":%d,\"message\":", code);
    (void)zeus_buf_push_str(&b, cbuf);
    (void)zeus_json_buf_str(&b, message != NULL ? message : "error");
    (void)zeus_buf_push_str(&b, "}}");
    (void)zeus_jsonrpc_write_message(stdout, (const char *)b.data, b.len);
    zeus_buf_free(&b);
}

static void lsp_handle_message(LspServer *srv, const ZeusJsonVal *msg) {
    if (msg == NULL || msg->kind != ZEUS_JSON_OBJECT) { return; }
    const char *method = zeus_json_get_str(msg, "method");
    const ZeusJsonVal *id = zeus_json_obj_get(msg, "id");
    const ZeusJsonVal *params = zeus_json_obj_get(msg, "params");
    if (method == NULL) { return; }

    if (strcmp(method, "exit") == 0) {
        srv->should_exit = true;
        return;
    }
    if (srv->shutdown_requested) {
        if (id != NULL) {
            lsp_send_error(id, -32600, "Server is shutting down");
        }
        return;
    }
    if (strcmp(method, "initialize") == 0) {
        if (id == NULL) { return; }
        /* Capture workspace root for cross-TU indexing & compile_commands.json auto-discovery */
        if (params != NULL && params->kind == ZEUS_JSON_OBJECT) {
            const char *ruri = zeus_json_get_str(params, "rootUri");
            const char *rpath = zeus_json_get_str(params, "rootPath");
            if (ruri != NULL && ruri[0] != '\0') {
                free(srv->root_path);
                srv->root_path = uri_to_fs_path(ruri);
            } else if (rpath != NULL && rpath[0] != '\0') {
                free(srv->root_path);
                srv->root_path = lsp_strdup(rpath);
            } else {
                const ZeusJsonVal *wf = zeus_json_obj_get(params, "workspaceFolders");
                if (wf != NULL && wf->kind == ZEUS_JSON_ARRAY && wf->arr.head != NULL) {
                    const char *wf_uri = zeus_json_get_str(wf->arr.head->val, "uri");
                    if (wf_uri != NULL && wf_uri[0] != '\0') {
                        free(srv->root_path);
                        srv->root_path = uri_to_fs_path(wf_uri);
                    }
                }
            }
            if (srv->root_path != NULL && srv->root_path[0] != '\0' && !srv->has_explicit_cc) {
                char cc_cand[1024];
                (void)snprintf(cc_cand, sizeof(cc_cand), "%s/compile_commands.json", srv->root_path);
                if (lsp_file_exists(cc_cand)) {
                    lsp_load_compile_commands(srv, cc_cand);
                } else {
                    (void)snprintf(cc_cand, sizeof(cc_cand), "%s/build/compile_commands.json",
                                   srv->root_path);
                    if (lsp_file_exists(cc_cand)) {
                        lsp_load_compile_commands(srv, cc_cand);
                    }
                }
                if (srv->ccmd_count == 0u) {
                    char inc_cand[1024];
                    (void)snprintf(inc_cand, sizeof(inc_cand), "%s/include", srv->root_path);
                    lsp_add_str(&srv->inc_dirs, &srv->inc_count, &srv->inc_cap, inc_cand);
                    (void)snprintf(inc_cand, sizeof(inc_cand), "%s/src", srv->root_path);
                    lsp_add_str(&srv->inc_dirs, &srv->inc_count, &srv->inc_cap, inc_cand);
                }
            }
        }
        static const char k_init_res[] =
            "{\"capabilities\":{"
            "\"textDocumentSync\":1,"
            "\"hoverProvider\":true,"
            "\"definitionProvider\":true,"
            "\"declarationProvider\":true,"
            "\"referencesProvider\":true,"
            "\"renameProvider\":{\"prepareProvider\":true},"
            "\"documentSymbolProvider\":true,"
            "\"workspaceSymbolProvider\":true,"
            "\"completionProvider\":{\"triggerCharacters\":[\".\",\">\",\"#\",\"\\\"\"]}"
            "},\"serverInfo\":{\"name\":\"zeus-lsp\",\"version\":\"" ZEUS_VERSION_STRING "\"}}";
        lsp_send_result(id, k_init_res, sizeof(k_init_res) - 1u);
        return;
    }
    if (strcmp(method, "initialized") == 0) {
        return;
    }
    if (strcmp(method, "shutdown") == 0) {
        srv->shutdown_requested = true;
        if (id != NULL) { lsp_send_result(id, "null", 4u); }
        return;
    }
    if (strcmp(method, "textDocument/didOpen") == 0) {
        const ZeusJsonVal *td = zeus_json_obj_get(params, "textDocument");
        const char *uri = zeus_json_get_str(td, "uri");
        const ZeusJsonVal *tv = zeus_json_obj_get(td, "text");
        int64_t ver = zeus_json_get_i64(td, "version", 0);
        if (uri != NULL && tv != NULL && tv->kind == ZEUS_JSON_STR) {
            LspDoc *doc = lsp_upsert_doc(srv, uri, tv->str.ptr, tv->str.len, ver);
            if (doc != NULL) {
                lsp_file_cache_invalidate(&srv->file_cache, doc->fs_path);
                lsp_analyze_doc(srv, doc);
                lsp_publish_diagnostics(doc, false);
                lsp_reanalyze_dependents(srv, doc->fs_path);
            }
        }
        return;
    }
    if (strcmp(method, "textDocument/didChange") == 0) {
        const ZeusJsonVal *td = zeus_json_obj_get(params, "textDocument");
        const char *uri = zeus_json_get_str(td, "uri");
        int64_t ver = zeus_json_get_i64(td, "version", 0);
        const ZeusJsonVal *changes = zeus_json_obj_get(params, "contentChanges");
        size_t n = zeus_json_arr_len(changes);
        if (uri != NULL && n > 0u) {
            const ZeusJsonVal *last = (changes != NULL && changes->kind == ZEUS_JSON_ARRAY && changes->arr.tail != NULL)
                                         ? changes->arr.tail->val
                                         : NULL;
            const ZeusJsonVal *tv = zeus_json_obj_get(last, "text");
            if (tv != NULL && tv->kind == ZEUS_JSON_STR) {
                LspDoc *doc = lsp_upsert_doc(srv, uri, tv->str.ptr, tv->str.len, ver);
                if (doc != NULL) {
                    lsp_file_cache_invalidate(&srv->file_cache, doc->fs_path);
                    lsp_analyze_doc(srv, doc);
                    lsp_publish_diagnostics(doc, false);
                    lsp_reanalyze_dependents(srv, doc->fs_path);
                }
            }
        }
        return;
    }
    if (strcmp(method, "textDocument/didClose") == 0) {
        const ZeusJsonVal *td = zeus_json_obj_get(params, "textDocument");
        const char *uri = zeus_json_get_str(td, "uri");
        for (size_t i = 0u; i < srv->doc_count; i++) {
            if (uri != NULL && srv->docs[i]->uri != NULL && strcmp(srv->docs[i]->uri, uri) == 0) {
                char *closed_path = lsp_strdup(srv->docs[i]->fs_path);
                lsp_publish_diagnostics(srv->docs[i], true);
                lsp_doc_free(srv->docs[i]);
                srv->docs[i] = srv->docs[--srv->doc_count];
                if (closed_path != NULL) {
                    lsp_file_cache_invalidate(&srv->file_cache, closed_path);
                    lsp_index_remove_tu(&srv->index, closed_path);
                    lsp_index_one_file(srv, closed_path);
                    lsp_reanalyze_dependents(srv, closed_path);
                    free(closed_path);
                }
                break;
            }
        }
        return;
    }
    if (strcmp(method, "textDocument/hover") == 0) {
        if (id != NULL) { handle_hover(srv, id, params); }
        return;
    }
    if (strcmp(method, "textDocument/definition") == 0) {
        if (id != NULL) { handle_definition(srv, id, params); }
        return;
    }
    if (strcmp(method, "textDocument/declaration") == 0) {
        if (id != NULL) { handle_declaration(srv, id, params); }
        return;
    }
    if (strcmp(method, "textDocument/references") == 0) {
        if (id != NULL) { handle_references(srv, id, params); }
        return;
    }
    if (strcmp(method, "textDocument/prepareRename") == 0) {
        if (id != NULL) { handle_prepare_rename(srv, id, params); }
        return;
    }
    if (strcmp(method, "textDocument/rename") == 0) {
        if (id != NULL) { handle_rename(srv, id, params); }
        return;
    }
    if (strcmp(method, "textDocument/documentSymbol") == 0) {
        if (id != NULL) { handle_document_symbol(srv, id, params); }
        return;
    }
    if (strcmp(method, "workspace/symbol") == 0) {
        if (id != NULL) { handle_workspace_symbol(srv, id, params); }
        return;
    }
    if (strcmp(method, "textDocument/completion") == 0) {
        if (id != NULL) { handle_completion(srv, id, params); }
        return;
    }
    /* Unknown request with id -> return JSON-RPC MethodNotFound (-32601) */
    if (id != NULL) {
        lsp_send_error(id, -32601, "Method not found");
    }
}

static void lsp_server_free(LspServer *srv) {
    for (size_t i = 0u; i < srv->inc_count; i++) { free(srv->inc_dirs[i]); }
    free(srv->inc_dirs);
    for (size_t i = 0u; i < srv->sys_count; i++) { free(srv->sys_dirs[i]); }
    free(srv->sys_dirs);
    for (size_t i = 0u; i < srv->def_count; i++) {
        free(srv->defs[i].name);
        free(srv->defs[i].value);
    }
    free(srv->defs);
    for (size_t i = 0u; i < srv->ccmd_count; i++) {
        free(srv->ccmds[i].file);
        free(srv->ccmds[i].directory);
        for (size_t j = 0u; j < srv->ccmds[i].inc_count; j++) { free(srv->ccmds[i].inc_dirs[j]); }
        free(srv->ccmds[i].inc_dirs);
        for (size_t j = 0u; j < srv->ccmds[i].sys_count; j++) { free(srv->ccmds[i].sys_dirs[j]); }
        free(srv->ccmds[i].sys_dirs);
        for (size_t j = 0u; j < srv->ccmds[i].def_count; j++) {
            free(srv->ccmds[i].defs[j].name);
            free(srv->ccmds[i].defs[j].value);
        }
        free(srv->ccmds[i].defs);
    }
    free(srv->ccmds);
    for (size_t i = 0u; i < srv->doc_count; i++) { lsp_doc_free(srv->docs[i]); }
    free(srv->docs);
    lsp_index_free(&srv->index);
    lsp_file_cache_free(&srv->file_cache);
    free(srv->root_path);
}

int zeus_lsp_main(int argc, char **argv) {
    zeus_jsonrpc_init_stdio();

    LspServer srv;
    memset(&srv, 0, sizeof(srv));
    srv.target = zeus_target_get(ZEUS_TARGET_HOST);
    lsp_file_cache_init(&srv.file_cache, lsp_open_doc_overlay_cb, &srv);
    lsp_index_init(&srv.index);

    const char *cc_path = NULL;
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            fprintf(stdout,
                    "Usage: zeus lsp [options]\n"
                    "Zero-dependency C11/C23/Safe C Language Server (JSON-RPC 2.0 over stdio)\n"
                    "  -I <dir>, -isystem <dir>      Include search paths\n"
                    "  -D <name>[=<val>], -U <name>  Preprocessor macro definitions\n"
                    "  -std=c11 | -std=c23           C standard mode\n"
                    "  -fsafe-c                      Enable Safe C diagnostics & hover contracts\n"
                    "  -fsafe-c-bounds=proven|runtime Safe C bounds checking mode\n"
                    "  --compile-commands=<path>     Load per-file flags from compile_commands.json\n");
            lsp_server_free(&srv);
            return 0;
        } else if (strcmp(a, "-I") == 0 && i + 1 < argc) {
            lsp_add_str(&srv.inc_dirs, &srv.inc_count, &srv.inc_cap, argv[++i]);
        } else if (strncmp(a, "-I", 2u) == 0 && a[2] != '\0') {
            lsp_add_str(&srv.inc_dirs, &srv.inc_count, &srv.inc_cap, a + 2);
        } else if (strcmp(a, "-isystem") == 0 && i + 1 < argc) {
            lsp_add_str(&srv.sys_dirs, &srv.sys_count, &srv.sys_cap, argv[++i]);
        } else if (strcmp(a, "-D") == 0 && i + 1 < argc) {
            lsp_add_def(&srv.defs, &srv.def_count, &srv.def_cap, argv[++i], false);
        } else if (strncmp(a, "-D", 2u) == 0 && a[2] != '\0') {
            lsp_add_def(&srv.defs, &srv.def_count, &srv.def_cap, a + 2, false);
        } else if (strcmp(a, "-U") == 0 && i + 1 < argc) {
            lsp_add_def(&srv.defs, &srv.def_count, &srv.def_cap, argv[++i], true);
        } else if (strncmp(a, "-U", 2u) == 0 && a[2] != '\0') {
            lsp_add_def(&srv.defs, &srv.def_count, &srv.def_cap, a + 2, true);
        } else if (strcmp(a, "-std=c23") == 0 || strcmp(a, "-std=c2x") == 0) {
            srv.c23_mode = true;
        } else if (strcmp(a, "-std=c11") == 0) {
            srv.c23_mode = false;
        } else if (strcmp(a, "-fsafe-c") == 0) {
            srv.safec_flags |= ZEUS_SAFEC_ENABLE;
        } else if (strcmp(a, "-fsafe-c-bounds=proven") == 0) {
            srv.safec_flags |= ZEUS_SAFEC_ENABLE;
            srv.safec_bounds = ZEUS_SAFEC_BOUNDS_PROVEN;
        } else if (strcmp(a, "-fsafe-c-bounds=runtime") == 0) {
            srv.safec_flags |= ZEUS_SAFEC_ENABLE;
            srv.safec_bounds = ZEUS_SAFEC_BOUNDS_RUNTIME;
        } else if (strcmp(a, "-fno-safe-c-ownership") == 0) {
            srv.safec_flags |= ZEUS_SAFEC_NO_OWNERSHIP;
        } else if (strcmp(a, "-fsafe-c-forbid-unsafe") == 0) {
            srv.safec_flags |= ZEUS_SAFEC_FORBID_UNSAFE;
        } else if (strncmp(a, "--compile-commands=", 19u) == 0) {
            cc_path = a + 19u;
        } else if (strcmp(a, "--compile-commands") == 0 && i + 1 < argc) {
            cc_path = argv[++i];
        }
    }

    lsp_add_default_sys_includes(&srv);
    if (cc_path != NULL) {
        srv.has_explicit_cc = true;
        lsp_load_compile_commands(&srv, cc_path);
    }

    ZeusBuf body;
    zeus_buf_init(&body);
    ZeusArena msg_arena;
    zeus_arena_init(&msg_arena, 16u * 1024u);

    while (!srv.should_exit && zeus_jsonrpc_read_message(stdin, &body)) {
        zeus_arena_reset(&msg_arena);
        ZeusJsonVal *msg = NULL;
        if (zeus_json_parse(&msg_arena, (const char *)body.data, body.len, &msg)) {
            lsp_handle_message(&srv, msg);
        }
    }

    int rc = (srv.should_exit && !srv.shutdown_requested) ? 1 : 0;
    zeus_arena_free(&msg_arena);
    zeus_buf_free(&body);
    lsp_server_free(&srv);
    return rc;
}
