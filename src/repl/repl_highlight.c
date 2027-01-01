#include "repl/repl_internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define H_RESET      "\x1b[0m"
#define H_DIM        "\x1b[2m"
#define H_BOLD       "\x1b[1m"
#define H_RED        "\x1b[31m"
#define H_BRED       "\x1b[1;31m"
#define H_GREEN      "\x1b[32m"
#define H_YELLOW     "\x1b[33m"
#define H_BLUE       "\x1b[34m"
#define H_BBLUE      "\x1b[1;34m"
#define H_MAGENTA    "\x1b[35m"
#define H_BMAGENTA   "\x1b[1;35m"
#define H_CYAN       "\x1b[36m"
#define H_BCYAN      "\x1b[1;36m"
#define H_MATCH      "\x1b[1;7m"

static bool is_id_start(char c) {
    return isalpha((unsigned char)c) || c == '_';
}

static bool is_id_cont(char c) {
    return isalnum((unsigned char)c) || c == '_';
}

static bool str_in_list(const char *s, size_t n, const char *const *list) {
    for (size_t i = 0u; list[i] != NULL; i++) {
        if (strlen(list[i]) == n && memcmp(s, list[i], n) == 0) { return true; }
    }
    return false;
}

static const char *const C11_KEYWORDS[] = {
    "auto", "break", "case", "const", "continue", "default", "do", "else",
    "enum", "extern", "for", "goto", "if", "inline", "register", "restrict",
    "return", "sizeof", "static", "struct", "switch", "typedef", "union",
    "volatile", "while", "_Alignas", "_Alignof", "_Atomic", "_Generic",
    "_Noreturn", "_Static_assert", "_Thread_local", "alignas", "alignof",
    "static_assert", "thread_local", "true", "false", "NULL", NULL
};

static const char *const C11_TYPES[] = {
    "void", "bool", "_Bool", "char", "short", "int", "long", "signed",
    "unsigned", "float", "double", "__int128", "__int128_t", "__uint128_t",
    "int8_t", "int16_t", "int32_t", "int64_t", "uint8_t", "uint16_t",
    "uint32_t", "uint64_t", "size_t", "ssize_t", "ptrdiff_t", "intptr_t",
    "uintptr_t", "intmax_t", "uintmax_t", "FILE", "va_list", NULL
};

static const char *const SAFEC_KEYWORDS[] = {
    "_Owned", "_Owned_handle", "_Nullable", "_Nonnull", "__single",
    "__bidi_indexable", "__indexable", "__counted_by", "__sized_by",
    "__ended_by", "__null_terminated", "__unsafe", "__bounds_proven",
    "_Take", "_Take_handle", "_Slice", "_Set", "_Pre", "_Post",
    "_Pure", "_Nodiscard", "_Must_use", "_View", "_Interface", "_Tagged_union",
    "_When", "__builtin_safec_take", NULL
};

/* Find index of bracket matching cursor_pos, or (size_t)-1 if none */
static size_t find_matching_bracket(const char *src, size_t len, size_t cursor_pos) {
    if (cursor_pos >= len) { return (size_t)-1; }
    char c = src[cursor_pos];
    char open_ch = '\0', close_ch = '\0';
    int dir = 0;
    if (c == '(') { open_ch = '('; close_ch = ')'; dir = 1; }
    else if (c == '[') { open_ch = '['; close_ch = ']'; dir = 1; }
    else if (c == '{') { open_ch = '{'; close_ch = '}'; dir = 1; }
    else if (c == ')') { open_ch = '('; close_ch = ')'; dir = -1; }
    else if (c == ']') { open_ch = '['; close_ch = ']'; dir = -1; }
    else if (c == '}') { open_ch = '{'; close_ch = '}'; dir = -1; }
    else { return (size_t)-1; }

    int depth = 0;
    if (dir > 0) {
        for (size_t i = cursor_pos; i < len; i++) {
            if (src[i] == open_ch) { depth++; }
            else if (src[i] == close_ch) {
                depth--;
                if (depth == 0) { return i; }
            }
        }
    } else {
        for (size_t i = cursor_pos + 1u; i > 0u; i--) {
            size_t idx = i - 1u;
            if (src[idx] == close_ch) { depth++; }
            else if (src[idx] == open_ch) {
                depth--;
                if (depth == 0) { return idx; }
            }
        }
    }
    return (size_t)-1;
}

char *zeus_repl_highlight(const char *src, size_t len, size_t cursor_pos, bool color_enabled) {
    if (src == NULL) { return zeus_repl_strdup(""); }
    if (!color_enabled) { return zeus_repl_strndup(src, len); }

    ZeusBuf out;
    zeus_buf_init(&out);
    (void)zeus_buf_reserve(&out, len * 2u + 32u);

    size_t match_pos = find_matching_bracket(src, len, cursor_pos);
    size_t i = 0u;
    bool at_line_start = true;

    while (i < len) {
        char c = src[i];
        char next = (i + 1u < len) ? src[i + 1u] : '\0';

        if (c == '\n') {
            (void)zeus_buf_push_u8(&out, '\n');
            at_line_start = true;
            i++;
            continue;
        }
        if (c == ' ' || c == '\t' || c == '\r') {
            (void)zeus_buf_push_u8(&out, (uint8_t)c);
            i++;
            continue;
        }

        /* :magic or \magic command at start of line */
        if (at_line_start && (c == ':' || c == '\\')) {
            size_t j = i + 1u;
            while (j < len && !isspace((unsigned char)src[j])) { j++; }
            (void)zeus_buf_push_str(&out, H_BMAGENTA);
            (void)zeus_buf_push_bytes(&out, src + i, j - i);
            (void)zeus_buf_push_str(&out, H_RESET);
            at_line_start = false;
            i = j;
            continue;
        }

        /* Shell escape !cmd */
        if (at_line_start && c == '!') {
            (void)zeus_buf_push_str(&out, H_BRED);
            (void)zeus_buf_push_u8(&out, '!');
            (void)zeus_buf_push_str(&out, H_RESET);
            at_line_start = false;
            i++;
            continue;
        }

        /* Preprocessor directive (#include, #define, ...) */
        if (at_line_start && c == '#') {
            size_t j = i + 1u;
            while (j < len && (src[j] == ' ' || src[j] == '\t')) { j++; }
            while (j < len && is_id_cont(src[j])) { j++; }
            (void)zeus_buf_push_str(&out, H_BLUE);
            (void)zeus_buf_push_bytes(&out, src + i, j - i);
            (void)zeus_buf_push_str(&out, H_RESET);
            at_line_start = false;
            i = j;
            /* Highlight <header.h> after #include */
            size_t k = i;
            while (k < len && (src[k] == ' ' || src[k] == '\t')) { k++; }
            if (k < len && src[k] == '<') {
                (void)zeus_buf_push_bytes(&out, src + i, k - i);
                size_t end_h = k + 1u;
                while (end_h < len && src[end_h] != '>' && src[end_h] != '\n') { end_h++; }
                if (end_h < len && src[end_h] == '>') { end_h++; }
                (void)zeus_buf_push_str(&out, H_GREEN);
                (void)zeus_buf_push_bytes(&out, src + k, end_h - k);
                (void)zeus_buf_push_str(&out, H_RESET);
                i = end_h;
            }
            continue;
        }

        at_line_start = false;

        /* Line comment */
        if (c == '/' && next == '/') {
            size_t j = i + 2u;
            while (j < len && src[j] != '\n') { j++; }
            (void)zeus_buf_push_str(&out, H_DIM);
            (void)zeus_buf_push_bytes(&out, src + i, j - i);
            (void)zeus_buf_push_str(&out, H_RESET);
            i = j;
            continue;
        }

        /* Block comment */
        if (c == '/' && next == '*') {
            size_t j = i + 2u;
            while (j < len) {
                if (src[j] == '*' && j + 1u < len && src[j + 1u] == '/') {
                    j += 2u;
                    break;
                }
                j++;
            }
            (void)zeus_buf_push_str(&out, H_DIM);
            (void)zeus_buf_push_bytes(&out, src + i, j - i);
            (void)zeus_buf_push_str(&out, H_RESET);
            i = j;
            continue;
        }

        /* String or char literal */
        if (c == '"' || c == '\'') {
            char q = c;
            size_t j = i + 1u;
            while (j < len) {
                if (src[j] == '\\' && j + 1u < len) { j += 2u; continue; }
                if (src[j] == q) { j++; break; }
                if (src[j] == '\n') { break; }
                j++;
            }
            (void)zeus_buf_push_str(&out, H_GREEN);
            (void)zeus_buf_push_bytes(&out, src + i, j - i);
            (void)zeus_buf_push_str(&out, H_RESET);
            i = j;
            continue;
        }

        /* Numeric literal (decimal, hex, binary, float) */
        if (isdigit((unsigned char)c) || (c == '.' && isdigit((unsigned char)next))) {
            size_t j = i + 1u;
            while (j < len) {
                char nc = src[j];
                if (isalnum((unsigned char)nc) || nc == '.' || nc == '_') {
                    j++;
                } else if ((nc == '+' || nc == '-') && j > i &&
                           (src[j - 1u] == 'e' || src[j - 1u] == 'E' ||
                            src[j - 1u] == 'p' || src[j - 1u] == 'P')) {
                    j++;
                } else {
                    break;
                }
            }
            (void)zeus_buf_push_str(&out, H_YELLOW);
            (void)zeus_buf_push_bytes(&out, src + i, j - i);
            (void)zeus_buf_push_str(&out, H_RESET);
            i = j;
            continue;
        }

        /* Identifier / Keyword / Type / Safe C / Function call */
        if (is_id_start(c)) {
            size_t j = i + 1u;
            while (j < len && is_id_cont(src[j])) { j++; }
            size_t id_len = j - i;
            if (str_in_list(src + i, id_len, SAFEC_KEYWORDS)) {
                (void)zeus_buf_push_str(&out, H_BCYAN);
                (void)zeus_buf_push_bytes(&out, src + i, id_len);
                (void)zeus_buf_push_str(&out, H_RESET);
            } else if (str_in_list(src + i, id_len, C11_KEYWORDS)) {
                (void)zeus_buf_push_str(&out, H_MAGENTA);
                (void)zeus_buf_push_bytes(&out, src + i, id_len);
                (void)zeus_buf_push_str(&out, H_RESET);
            } else if (str_in_list(src + i, id_len, C11_TYPES)) {
                (void)zeus_buf_push_str(&out, H_CYAN);
                (void)zeus_buf_push_bytes(&out, src + i, id_len);
                (void)zeus_buf_push_str(&out, H_RESET);
            } else {
                size_t k = j;
                while (k < len && (src[k] == ' ' || src[k] == '\t')) { k++; }
                if (k < len && src[k] == '(') {
                    (void)zeus_buf_push_str(&out, H_BBLUE);
                    (void)zeus_buf_push_bytes(&out, src + i, id_len);
                    (void)zeus_buf_push_str(&out, H_RESET);
                } else {
                    (void)zeus_buf_push_bytes(&out, src + i, id_len);
                }
            }
            i = j;
            continue;
        }

        /* Matching bracket highlight */
        if (match_pos != (size_t)-1 && (i == cursor_pos || i == match_pos)) {
            (void)zeus_buf_push_str(&out, H_MATCH);
            (void)zeus_buf_push_u8(&out, (uint8_t)c);
            (void)zeus_buf_push_str(&out, H_RESET);
            i++;
            continue;
        }

        (void)zeus_buf_push_u8(&out, (uint8_t)c);
        i++;
    }

    return zeus_repl_buf_detach(&out);
}

/* ---- Remapped Diagnostic + Colored Caret Underline Formatter ---- */

static void append_source_caret_line(const char *user_src, uint32_t line_no, uint32_t col_no,
                                     bool color, ZeusBuf *out) {
    if (user_src == NULL || line_no == 0u) { return; }
    const char *p = user_src;
    uint32_t cur = 1u;
    while (*p != '\0' && cur < line_no) {
        if (*p == '\n') { cur++; }
        p++;
    }
    if (cur != line_no || *p == '\0') { return; }
    const char *end = p;
    while (*end != '\0' && *end != '\n') { end++; }
    size_t llen = (size_t)(end - p);

    if (color) { (void)zeus_buf_push_str(out, H_DIM); }
    zeus_repl_buf_appendf(out, " %4u | ", line_no);
    if (color) { (void)zeus_buf_push_str(out, H_RESET); }
    char *hl = zeus_repl_highlight(p, llen, (size_t)-1, color);
    if (hl != NULL) {
        (void)zeus_buf_push_str(out, hl);
        free(hl);
    } else {
        (void)zeus_buf_push_bytes(out, p, llen);
    }
    (void)zeus_buf_push_u8(out, '\n');

    if (col_no > 0u) {
        if (color) { (void)zeus_buf_push_str(out, H_DIM); }
        (void)zeus_buf_push_str(out, "      | ");
        if (color) { (void)zeus_buf_push_str(out, H_RESET); }
        for (uint32_t c = 1u; c < col_no && (size_t)(c - 1u) < llen; c++) {
            (void)zeus_buf_push_u8(out, p[c - 1u] == '\t' ? '\t' : ' ');
        }
        if (color) { (void)zeus_buf_push_str(out, H_BRED); }
        (void)zeus_buf_push_u8(out, '^');
        if (color) { (void)zeus_buf_push_str(out, H_RESET); }
        (void)zeus_buf_push_u8(out, '\n');
    }
}

void zeus_repl_format_diags_remapped(const ZeusDiagList *diags, const char *user_src,
                                    bool color, ZeusBuf *out) {
    if (diags == NULL || out == NULL) { return; }
    for (size_t i = 0u; i < diags->count; i++) {
        const ZeusDiag *d = &diags->items[i];
        const char *sev = "error";
        const char *scol = H_BRED;
        if (d->severity == ZEUS_DIAG_WARNING) { sev = "warning"; scol = H_YELLOW; }
        else if (d->severity == ZEUS_DIAG_NOTE) { sev = "note"; scol = H_CYAN; }
        else if (d->severity == ZEUS_DIAG_FATAL) { sev = "fatal"; scol = H_BRED; }

        bool is_repl = (d->loc.filename != NULL && strcmp(d->loc.filename, "<repl>") == 0);
        if (color) { (void)zeus_buf_push_str(out, H_BOLD); }
        if (d->loc.filename != NULL && d->loc.line > 0u) {
            zeus_repl_buf_appendf(out, "%s:%u:%u: ", d->loc.filename, d->loc.line,
                                 d->loc.col > 0u ? d->loc.col : 1u);
        }
        if (color) { (void)zeus_buf_push_str(out, scol); }
        zeus_repl_buf_appendf(out, "%s: ", sev);
        if (color) { (void)zeus_buf_push_str(out, H_RESET); }
        (void)zeus_buf_push_str(out, d->message != NULL ? d->message : "");
        (void)zeus_buf_push_u8(out, '\n');

        if (is_repl && user_src != NULL && d->loc.line > 0u) {
            append_source_caret_line(user_src, d->loc.line, d->loc.col, color, out);
        }
    }
}
