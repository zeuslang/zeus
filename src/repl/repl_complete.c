#include "repl/repl_internal.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

typedef struct CompList {
    ZeusReplCompletion *items;
    size_t count;
    size_t cap;
} CompList;

static bool is_id_ch(char c) {
    return isalnum((unsigned char)c) || c == '_';
}

static bool has_prefix(const char *s, const char *pref, size_t plen) {
    return strncmp(s, pref, plen) == 0;
}

static void comp_add(CompList *cl, const char *text, const char *detail) {
    if (text == NULL || text[0] == '\0') { return; }
    for (size_t i = 0u; i < cl->count; i++) {
        if (strcmp(cl->items[i].text, text) == 0) { return; }
    }
    if (cl->count == cl->cap) {
        size_t nc = cl->cap == 0u ? 16u : cl->cap * 2u;
        ZeusReplCompletion *ni = (ZeusReplCompletion *)realloc(
            cl->items, nc * sizeof(ZeusReplCompletion));
        if (ni == NULL) { return; }
        cl->items = ni;
        cl->cap = nc;
    }
    cl->items[cl->count].text = zeus_repl_strdup(text);
    cl->items[cl->count].detail = detail != NULL ? zeus_repl_strdup(detail) : NULL;
    cl->count++;
}

static int cmp_comp(const void *a, const void *b) {
    const ZeusReplCompletion *ca = (const ZeusReplCompletion *)a;
    const ZeusReplCompletion *cb = (const ZeusReplCompletion *)b;
    return strcmp(ca->text, cb->text);
}

static const struct {
    const char *name;
    const char *desc;
} MAGIC_CMDS[] = {
    { "asm",          "disassemble fn/expr" },
    { "ast",          "dump AST & type" },
    { "bench",        "benchmark expr (interp vs jit)" },
    { "clear",        "clear terminal screen" },
    { "clearhistory", "clear command history" },
    { "edit",         "edit fn/file in $EDITOR" },
    { "err",          "show last diagnostic" },
    { "funcs",        "list session functions" },
    { "help",         "show help" },
    { "history",      "show recent history" },
    { "ir",           "dump SSA IR" },
    { "load",         "load C file into session" },
    { "mode",         "switch interp / jit" },
    { "opt",          "set -O0 / -O1 / -O2" },
    { "quit",         "exit REPL" },
    { "reload",       "hot-reload C file preserving state" },
    { "reset",        "clear session state" },
    { "run",          "load and run C file" },
    { "safec",        "toggle Safe C (on/off/proven)" },
    { "save",         "export session to .c file" },
    { "time",         "time single evaluation" },
    { "timer",        "set auto-timer (auto/on/off)" },
    { "types",        "list session types" },
    { "undo",         "undo last session change" },
    { "vars",         "list session variables" }
};

static const char *const STD_HEADERS[] = {
    "assert.h", "ctype.h", "errno.h", "float.h", "inttypes.h", "limits.h",
    "math.h", "safec.h", "stdalign.h", "stdarg.h", "stdbool.h", "stddef.h",
    "stdint.h", "stdio.h", "stdlib.h", "stdnoreturn.h", "string.h",
    "threads.h", "time.h", NULL
};

static const char *const KW_CANDIDATES[] = {
    "auto", "bool", "break", "case", "char", "const", "continue", "default",
    "do", "double", "else", "enum", "extern", "false", "float", "for", "goto",
    "if", "inline", "int", "int8_t", "int16_t", "int32_t", "int64_t",
    "long", "NULL", "ptrdiff_t", "restrict", "return", "short", "signed",
    "size_t", "sizeof", "static", "static_assert", "struct", "switch", "true",
    "typedef", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "union",
    "unsigned", "void", "volatile", "while", "__int128",
    "_Owned", "_Owned_handle", "_Nullable", "_Nonnull", "__single",
    "__counted_by", "__sized_by", "__null_terminated", "__unsafe",
    "__bounds_proven", "_Take", "_Take_handle", "_Slice", "_Set",
    "__builtin_safec_take", NULL
};

static const char *const LIBC_CANDIDATES[] = {
    "printf", "snprintf", "puts", "putchar", "malloc", "calloc", "realloc",
    "free", "memcpy", "memmove", "memset", "memcmp", "strlen", "strcmp",
    "strncmp", "strchr", "strstr", "abs", "labs", "llabs", "sqrt", "sqrtf",
    "fabs", "sin", "cos", "tan", "pow", "exp", "log", "log2", "log10",
    "floor", "ceil", "round", "fmod", "atan2", "hypot", "M_PI", "M_E", NULL
};

void zeus_repl_complete(ZeusRepl *r, const char *line, size_t len, size_t cursor_pos,
                       ZeusReplCompletions *out) {
    if (out == NULL) { return; }
    memset(out, 0, sizeof(*out));
    if (line == NULL) { return; }
    if (cursor_pos > len) { cursor_pos = len; }

    CompList cl;
    memset(&cl, 0, sizeof(cl));

    /* Find start of current line segment */
    size_t lstart = cursor_pos;
    while (lstart > 0u && line[lstart - 1u] != '\n') { lstart--; }
    size_t p = lstart;
    while (p < cursor_pos && (line[p] == ' ' || line[p] == '\t')) { p++; }

    /* 1. Magic command completion (:cmd or \cmd) */
    if (p < cursor_pos && (line[p] == ':' || line[p] == '\\')) {
        size_t cmd_start = p + 1u;
        bool has_space = false;
        for (size_t k = cmd_start; k < cursor_pos; k++) {
            if (isspace((unsigned char)line[k])) { has_space = true; break; }
        }
        if (!has_space) {
            const char *pref = line + cmd_start;
            size_t plen = cursor_pos - cmd_start;
            for (size_t i = 0u; i < sizeof(MAGIC_CMDS) / sizeof(MAGIC_CMDS[0]); i++) {
                if (has_prefix(MAGIC_CMDS[i].name, pref, plen)) {
                    comp_add(&cl, MAGIC_CMDS[i].name, MAGIC_CMDS[i].desc);
                }
            }
            out->replace_start = cmd_start;
            out->replace_end = cursor_pos;
            out->items = cl.items;
            out->count = cl.count;
            return;
        }
    }

    /* 2. #include <...> header completion */
    if (p < cursor_pos && line[p] == '#') {
        size_t k = p + 1u;
        while (k < cursor_pos && (line[k] == ' ' || line[k] == '\t')) { k++; }
        if (k + 7u <= cursor_pos && strncmp(line + k, "include", 7u) == 0) {
            size_t lt = k + 7u;
            while (lt < cursor_pos && line[lt] != '<' && line[lt] != '"') { lt++; }
            if (lt < cursor_pos && (line[lt] == '<' || line[lt] == '"')) {
                size_t hstart = lt + 1u;
                const char *pref = line + hstart;
                size_t plen = cursor_pos - hstart;
                for (size_t i = 0u; STD_HEADERS[i] != NULL; i++) {
                    if (has_prefix(STD_HEADERS[i], pref, plen)) {
                        comp_add(&cl, STD_HEADERS[i], "header");
                    }
                }
                if (r != NULL) {
                    for (size_t i = 0u; i < r->virt_hdr_count; i++) {
                        if (has_prefix(r->virt_hdrs[i].name, pref, plen)) {
                            comp_add(&cl, r->virt_hdrs[i].name, "virtual header");
                        }
                    }
                }
                if (cl.count > 1u) { qsort(cl.items, cl.count, sizeof(cl.items[0]), cmp_comp); }
                out->replace_start = hstart;
                out->replace_end = cursor_pos;
                out->items = cl.items;
                out->count = cl.count;
                return;
            }
        }
    }

    /* Extract identifier prefix immediately before cursor */
    size_t wstart = cursor_pos;
    while (wstart > lstart && is_id_ch(line[wstart - 1u])) { wstart--; }
    const char *pref = line + wstart;
    size_t plen = cursor_pos - wstart;

    /* 3. Struct/Union member completion (`v.<Tab>` or `p-><Tab>`) */
    size_t op_pos = wstart;
    while (op_pos > lstart && (line[op_pos - 1u] == ' ' || line[op_pos - 1u] == '\t')) { op_pos--; }
    bool is_dot = (op_pos > lstart && line[op_pos - 1u] == '.');
    bool is_arrow = (!is_dot && op_pos >= lstart + 2u &&
                     line[op_pos - 2u] == '-' && line[op_pos - 1u] == '>');
    if (r != NULL && (is_dot || is_arrow)) {
        size_t base_end = op_pos - (is_arrow ? 2u : 1u);
        while (base_end > lstart && (line[base_end - 1u] == ' ' || line[base_end - 1u] == '\t')) {
            base_end--;
        }
        size_t base_start = base_end;
        while (base_start > lstart && is_id_ch(line[base_start - 1u])) { base_start--; }
        if (base_end > base_start) {
            char *vname = zeus_repl_strndup(line + base_start, base_end - base_start);
            const ZeusType *vt = zeus_repl_find_var_type(r, vname);
            free(vname);
            if (vt != NULL && is_arrow && vt->kind == TY_PTR) { vt = vt->base; }
            if (vt != NULL && (vt->kind == TY_STRUCT || vt->kind == TY_UNION)) {
                for (const ZeusField *f = vt->fields; f != NULL; f = f->next) {
                    if (f->name.ptr != NULL && f->name.len > 0u &&
                        has_prefix(f->name.ptr, pref, plen)) {
                        ZeusBuf ft;
                        zeus_buf_init(&ft);
                        zeus_repl_format_type_name(&ft, f->type);
                        char *ft_s = zeus_repl_buf_detach(&ft);
                        comp_add(&cl, f->name.ptr, ft_s);
                        free(ft_s);
                    }
                }
                if (cl.count > 1u) { qsort(cl.items, cl.count, sizeof(cl.items[0]), cmp_comp); }
                out->replace_start = wstart;
                out->replace_end = cursor_pos;
                out->items = cl.items;
                out->count = cl.count;
                return;
            }
        }
    }

    /* 4. General identifier completion: session vars, funcs, types, keywords, prelude libc */
    if (r != NULL) {
        for (size_t i = 0u; i < r->var_count; i++) {
            if (r->vars[i].is_result_var && plen == 0u) { continue; }
            if (has_prefix(r->vars[i].name, pref, plen)) {
                comp_add(&cl, r->vars[i].name, r->vars[i].type_decl);
            }
        }
        for (size_t i = 0u; i < r->decl_count; i++) {
            if (r->decls[i].name != NULL && r->decls[i].name[0] != '\0' &&
                has_prefix(r->decls[i].name, pref, plen)) {
                comp_add(&cl, r->decls[i].name, r->decls[i].is_func ? "fn" : "type");
            }
        }
    }
    for (size_t i = 0u; KW_CANDIDATES[i] != NULL; i++) {
        if (has_prefix(KW_CANDIDATES[i], pref, plen)) {
            comp_add(&cl, KW_CANDIDATES[i], "keyword");
        }
    }
    if (r == NULL || (r->cfg.sandbox_flags & ZEUS_SANDBOX_NO_DEFAULT_LIBC) == 0u) {
        for (size_t i = 0u; LIBC_CANDIDATES[i] != NULL; i++) {
            if (has_prefix(LIBC_CANDIDATES[i], pref, plen)) {
                comp_add(&cl, LIBC_CANDIDATES[i], "libc");
            }
        }
    }
    if (cl.count > 1u) { qsort(cl.items, cl.count, sizeof(cl.items[0]), cmp_comp); }
    out->replace_start = wstart;
    out->replace_end = cursor_pos;
    out->items = cl.items;
    out->count = cl.count;
}

void zeus_repl_completions_free(ZeusReplCompletions *c) {
    if (c == NULL) { return; }
    for (size_t i = 0u; i < c->count; i++) {
        free(c->items[i].text);
        free(c->items[i].detail);
    }
    free(c->items);
    memset(c, 0, sizeof(*c));
}
