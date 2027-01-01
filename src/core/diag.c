#include "core/diag.h"
#include "core/os.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ZEUS_DIAG_INIT_CAP 16u
#define ZEUS_DIAG_MAX_SOURCE_BYTES (4u * 1024u * 1024u)

void zeus_diag_init(ZeusDiagList *list, ZeusArena *arena) {
    ZEUS_ASSERT(list != NULL);
    ZEUS_ASSERT(arena != NULL);
    memset(list, 0, sizeof(*list));
    list->arena = arena;
    list->max_errors = ZEUS_MAX_DIAG_ERRORS;
    list->color_mode = ZEUS_COLOR_AUTO;
    list->warn_flags = ZEUS_WARN_NONE;
    list->warn_error_flags = 0u;
    list->warn_disabled_flags = 0u;
}

void zeus_diag_free(ZeusDiagList *list) {
    if (list == NULL) {
        return;
    }
    free(list->items);
    free(list->sources);
    free((void *)list->sys_dirs);
    list->items = NULL;
    list->count = 0;
    list->cap = 0;
    list->error_count = 0;
    list->limit_exceeded = false;
    list->sources = NULL;
    list->source_count = 0;
    list->source_cap = 0;
    list->sys_dirs = NULL;
    list->sys_dir_count = 0;
    list->sys_dir_cap = 0;
}

void zeus_diag_add_system_dir(ZeusDiagList *list, const char *dir) {
    if (list == NULL || dir == NULL || dir[0] == '\0') { return; }
    for (size_t i = 0u; i < list->sys_dir_count; i++) {
        if (strcmp(list->sys_dirs[i], dir) == 0) { return; }
    }
    if (list->sys_dir_count == list->sys_dir_cap) {
        size_t nc = list->sys_dir_cap != 0u ? list->sys_dir_cap * 2u : 8u;
        const char **arr = (const char **)realloc((void *)list->sys_dirs, nc * sizeof(const char *));
        if (arr == NULL) { return; }
        list->sys_dirs = arr;
        list->sys_dir_cap = nc;
    }
    char *copy = zeus_arena_strdup(list->arena, dir);
    if (copy == NULL) { return; }
    list->sys_dirs[list->sys_dir_count++] = copy;
}

void zeus_diag_set_cb(ZeusDiagList *list, ZeusDiagFn cb, void *userdata) {
    ZEUS_ASSERT(list != NULL);
    list->callback = cb;
    list->userdata = userdata;
}

void zeus_diag_set_error_limit(ZeusDiagList *list, size_t max_errors) {
    if (list == NULL) { return; }
    list->max_errors = max_errors;
    if (max_errors == 0u || list->error_count < max_errors) {
        list->limit_exceeded = false;
    }
}

void zeus_diag_register_source(ZeusDiagList *list, const char *filename,
                              const char *buf, size_t len) {
    if (list == NULL || filename == NULL || filename[0] == '\0' || buf == NULL) {
        return;
    }
    for (size_t i = 0u; i < list->source_count; i++) {
        if (strcmp(list->sources[i].filename, filename) == 0) {
            list->sources[i].buf = buf;
            list->sources[i].len = len;
            return;
        }
    }
    if (list->source_count >= list->source_cap) {
        size_t ncap = list->source_cap != 0u ? list->source_cap * 2u : 16u;
        ZeusDiagSource *ns = (ZeusDiagSource *)zeus_realloc_array(list->sources, ncap,
                                                               sizeof(ZeusDiagSource));
        if (ns == NULL) { return; }
        list->sources = ns;
        list->source_cap = ncap;
    }
    const char *stored = zeus_arena_strdup(list->arena, filename);
    if (stored == NULL) { return; }
    list->sources[list->source_count].filename = stored;
    list->sources[list->source_count].buf = buf;
    list->sources[list->source_count].len = len;
    list->source_count++;
}

void zeus_diag_clear_sources(ZeusDiagList *list) {
    if (list == NULL) { return; }
    list->source_count = 0u;
}

bool zeus_diag_limit_reached(const ZeusDiagList *list) {
    ZEUS_ASSERT(list != NULL);
    return list->limit_exceeded;
}

static bool diag_ensure_cap(ZeusDiagList *list) {
    if (list->count < list->cap) {
        return true;
    }
    size_t new_cap = list->cap != 0 ? list->cap : ZEUS_DIAG_INIT_CAP;
    if (list->cap != 0) {
        if (!zeus_mul_size(list->cap, 2u, &new_cap)) {
            return false;
        }
    }
    size_t bytes = 0;
    if (!zeus_mul_size(new_cap, sizeof(ZeusDiag), &bytes)) {
        return false;
    }
    ZeusDiag *next = (ZeusDiag *)realloc(list->items, bytes);
    if (next == NULL) {
        return false;
    }
    list->items = next;
    list->cap = new_cap;
    return true;
}

void zeus_diag_mute_push(ZeusDiagList *list) {
    if (list != NULL) { list->mute_depth++; }
}

void zeus_diag_mute_pop(ZeusDiagList *list) {
    if (list != NULL && list->mute_depth > 0u) { list->mute_depth--; }
}

static void zeus_diag_emit_impl(ZeusDiagList *list, ZeusDiagSeverity severity,
                                ZeusSourceLoc loc, bool has_secondary,
                                ZeusSourceLoc secondary_loc, const char *secondary_label,
                                const char *msg) {
    ZEUS_ASSERT(list != NULL);
    ZEUS_ASSERT(msg != NULL);

    if (list->mute_depth > 0u) {
        return;
    }

    if (list->limit_exceeded) {
        return;
    }

    if (severity == ZEUS_DIAG_WARNING) {
        if ((list->warn_flags & ZEUS_WARN_SUPPRESS_ALL) != 0u) {
            return;
        }
        if ((list->warn_flags & ZEUS_WARN_ERROR) != 0u) {
            severity = ZEUS_DIAG_ERROR;
        }
    }

    if ((severity == ZEUS_DIAG_ERROR || severity == ZEUS_DIAG_FATAL) &&
        list->max_errors != 0u && list->error_count >= list->max_errors) {
        list->limit_exceeded = true;
        ZeusDiag lim;
        memset(&lim, 0, sizeof(lim));
        lim.severity = ZEUS_DIAG_FATAL;
        const char *lim_msg = zeus_arena_strdup(
            list->arena, "too many errors emitted, stopping now [-ferror-limit=]");
        lim.message = lim_msg != NULL
                          ? lim_msg
                          : "too many errors emitted, stopping now [-ferror-limit=]";
        if (diag_ensure_cap(list)) {
            list->items[list->count++] = lim;
        }
        if (list->callback != NULL) {
            list->callback(&lim, list->userdata);
        }
        return;
    }

    if (severity == ZEUS_DIAG_ERROR || severity == ZEUS_DIAG_FATAL) {
        list->error_count++;
    }

    const char *stored_msg = zeus_arena_strdup(list->arena, msg);
    if (stored_msg == NULL) {
        stored_msg = "out of memory formatting diagnostic";
    }
    const char *stored_file = loc.filename != NULL ? zeus_arena_strdup(list->arena, loc.filename) : NULL;

    ZeusDiag d;
    memset(&d, 0, sizeof(d));
    d.severity = severity;
    d.loc = loc;
    d.loc.filename = stored_file;
    d.message = stored_msg;
    if (has_secondary && secondary_loc.filename != NULL && secondary_loc.line > 0u) {
        d.has_secondary = true;
        d.secondary.loc = secondary_loc;
        d.secondary.loc.filename = zeus_arena_strdup(list->arena, secondary_loc.filename);
        d.secondary.label = (secondary_label != NULL && secondary_label[0] != '\0')
                                ? zeus_arena_strdup(list->arena, secondary_label)
                                : NULL;
    }

    if (diag_ensure_cap(list)) {
        list->items[list->count++] = d;
    }
    if (list->callback != NULL) {
        list->callback(&d, list->userdata);
    }
}

void zeus_diag_emit(ZeusDiagList *list, ZeusDiagSeverity severity, ZeusSourceLoc loc, const char *msg) {
    ZeusSourceLoc empty = {0};
    zeus_diag_emit_impl(list, severity, loc, false, empty, NULL, msg);
}

void zeus_diag_emit_span2(ZeusDiagList *list, ZeusDiagSeverity severity,
                          ZeusSourceLoc primary_loc, ZeusSourceLoc secondary_loc,
                          const char *secondary_label, const char *msg) {
    zeus_diag_emit_impl(list, severity, primary_loc, true, secondary_loc, secondary_label, msg);
}

void zeus_diag_emitf_span2(ZeusDiagList *list, ZeusDiagSeverity severity,
                           ZeusSourceLoc primary_loc, ZeusSourceLoc secondary_loc,
                           const char *secondary_label, const char *fmt, ...) {
    ZEUS_ASSERT(list != NULL);
    ZEUS_ASSERT(fmt != NULL);

    char stack_buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(stack_buf, sizeof(stack_buf), fmt, ap);
    va_end(ap);

    if (n < 0) {
        zeus_diag_emit_span2(list, severity, primary_loc, secondary_loc, secondary_label,
                             "diagnostic formatting error");
        return;
    }
    if ((size_t)n < sizeof(stack_buf)) {
        zeus_diag_emit_span2(list, severity, primary_loc, secondary_loc, secondary_label, stack_buf);
        return;
    }

    size_t needed = (size_t)n + 1u;
    char *heap_buf = (char *)malloc(needed);
    if (heap_buf == NULL) {
        zeus_diag_emit_span2(list, severity, primary_loc, secondary_loc, secondary_label, stack_buf);
        return;
    }
    va_start(ap, fmt);
    (void)vsnprintf(heap_buf, needed, fmt, ap);
    va_end(ap);

    zeus_diag_emit_span2(list, severity, primary_loc, secondary_loc, secondary_label, heap_buf);
    free(heap_buf);
}

void zeus_diag_emitf(ZeusDiagList *list, ZeusDiagSeverity severity, ZeusSourceLoc loc,
                    const char *fmt, ...) {
    ZEUS_ASSERT(list != NULL);
    ZEUS_ASSERT(fmt != NULL);

    char stack_buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(stack_buf, sizeof(stack_buf), fmt, ap);
    va_end(ap);

    if (n < 0) {
        zeus_diag_emit(list, severity, loc, "diagnostic formatting error");
        return;
    }
    if ((size_t)n < sizeof(stack_buf)) {
        zeus_diag_emit(list, severity, loc, stack_buf);
        return;
    }

    size_t needed = (size_t)n + 1u;
    char *heap_buf = (char *)malloc(needed);
    if (heap_buf == NULL) {
        zeus_diag_emit(list, severity, loc, stack_buf);
        return;
    }
    va_start(ap, fmt);
    (void)vsnprintf(heap_buf, needed, fmt, ap);
    va_end(ap);

    zeus_diag_emit(list, severity, loc, heap_buf);
    free(heap_buf);
}

static bool diag_is_system_file(const ZeusDiagList *list, const char *path) {
    if (path == NULL) { return false; }
    if (strncmp(path, "<builtin>/", 10u) == 0 ||
        strstr(path, "/usr/include") != NULL ||
        strstr(path, ".sdk/") != NULL ||
        strstr(path, "zeus_builtin/") != NULL ||
        strstr(path, "llvm-mingw/") != NULL ||
        strstr(path, "mingw32/include") != NULL) {
        return true;
    }
    if (list != NULL) {
        for (size_t i = 0u; i < list->sys_dir_count; i++) {
            const char *d = list->sys_dirs[i];
            size_t dl = strlen(d);
            while (dl > 1u && (d[dl - 1u] == '/' || d[dl - 1u] == '\\')) { dl--; }
            if (dl > 0u && strncmp(path, d, dl) == 0 &&
                (path[dl] == '/' || path[dl] == '\\' || path[dl] == '\0')) {
                return true;
            }
        }
    }
    return false;
}

bool zeus_diag_warnf(ZeusDiagList *list, uint32_t warn_bit, const char *flag_name,
                    ZeusSourceLoc loc, const char *fmt, ...) {
    if (list == NULL || (list->warn_flags & ZEUS_WARN_SUPPRESS_ALL) != 0u ||
        (list->warn_flags & warn_bit) == 0u) {
        return false;
    }
    if (diag_is_system_file(list, loc.filename)) {
        return false;
    }

    char body[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(body, sizeof(body), fmt, ap);
    va_end(ap);
    if (n < 0) { return false; }

    bool is_err = ((list->warn_flags & ZEUS_WARN_ERROR) != 0u) ||
                  ((list->warn_error_flags & warn_bit) != 0u);
    char full[600];
    if (flag_name != NULL && flag_name[0] != '\0') {
        if (is_err) {
            (void)snprintf(full, sizeof(full), "%s [-Werror=%s]", body, flag_name);
        } else {
            (void)snprintf(full, sizeof(full), "%s [-W%s]", body, flag_name);
        }
    } else {
        (void)snprintf(full, sizeof(full), "%s", body);
    }
    zeus_diag_emit(list, is_err ? ZEUS_DIAG_ERROR : ZEUS_DIAG_WARNING, loc, full);
    return true;
}

bool zeus_diag_warnf_default(ZeusDiagList *list, uint32_t warn_bit, const char *flag_name,
                            ZeusSourceLoc loc, const char *fmt, ...) {
    if (list == NULL || (list->warn_flags & ZEUS_WARN_SUPPRESS_ALL) != 0u ||
        (list->warn_disabled_flags & warn_bit) != 0u) {
        return false;
    }
    if (diag_is_system_file(list, loc.filename)) {
        return false;
    }

    char body[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(body, sizeof(body), fmt, ap);
    va_end(ap);
    if (n < 0) { return false; }

    bool is_err = ((list->warn_flags & ZEUS_WARN_ERROR) != 0u) ||
                  ((list->warn_error_flags & warn_bit) != 0u);
    char full[600];
    if (flag_name != NULL && flag_name[0] != '\0') {
        if (is_err) {
            (void)snprintf(full, sizeof(full), "%s [-Werror=%s]", body, flag_name);
        } else {
            (void)snprintf(full, sizeof(full), "%s [-W%s]", body, flag_name);
        }
    } else {
        (void)snprintf(full, sizeof(full), "%s", body);
    }
    zeus_diag_emit(list, is_err ? ZEUS_DIAG_ERROR : ZEUS_DIAG_WARNING, loc, full);
    return true;
}

static bool diag_use_color(ZeusColorMode mode, FILE *out) {
    if (mode == ZEUS_COLOR_ALWAYS) { return true; }
    if (mode == ZEUS_COLOR_NEVER) { return false; }
    const char *no_color = getenv("NO_COLOR");
    if (no_color != NULL && no_color[0] != '\0') { return false; }
    return zeus_os_is_tty(out);
}

static bool extract_line_from_buf(const char *buf, size_t len, uint32_t target_line,
                                  char *out_line, size_t out_cap, size_t *out_len) {
    if (buf == NULL || target_line == 0u || out_cap < 2u) { return false; }
    uint32_t cur = 1u;
    size_t i = 0u;
    while (i < len && cur < target_line) {
        if (buf[i] == '\n') { cur++; }
        i++;
    }
    if (cur != target_line || i > len) { return false; }
    size_t start = i;
    while (i < len && buf[i] != '\n' && buf[i] != '\r') { i++; }
    size_t llen = i - start;
    if (llen >= out_cap) { llen = out_cap - 1u; }
    if (llen > 0u) { memcpy(out_line, buf + start, llen); }
    out_line[llen] = '\0';
    *out_len = llen;
    return true;
}

static bool fetch_source_line(const ZeusDiagList *list, const char *filename, uint32_t line,
                              char *out_line, size_t out_cap, size_t *out_len) {
    if (filename == NULL || filename[0] == '\0' || line == 0u || out_cap < 2u) { return false; }
    if (list != NULL) {
        for (size_t i = list->source_count; i-- > 0u;) {
            if (strcmp(list->sources[i].filename, filename) == 0) {
                return extract_line_from_buf(list->sources[i].buf, list->sources[i].len,
                                             line, out_line, out_cap, out_len);
            }
        }
        if (list->no_fs_read) {
            return false;
        }
    }
    if (filename[0] == '<') { return false; }
    uint8_t *data = NULL;
    size_t len = 0u;
    ZeusReadFileStatus st = zeus_read_regular_file_limited(
        filename, true, ZEUS_DIAG_MAX_SOURCE_BYTES, ZEUS_DIAG_MAX_SOURCE_BYTES,
        false, &data, &len);
    if (st != ZEUS_READ_FILE_OK || data == NULL) {
        free(data);
        return false;
    }
    bool ok = extract_line_from_buf((const char *)data, len, line, out_line, out_cap, out_len);
    free(data);
    return ok;
}

#define ZEUS_DIAG_WINDOW_COLS 80u

static void diag_render_snippet(FILE *out, uint32_t line_no, const char *line_buf, size_t line_len,
                                bool has_pri, uint32_t pri_col, uint32_t pri_len,
                                bool has_sec, uint32_t sec_col, uint32_t sec_len,
                                const char *sec_label,
                                const char *c_caret, const char *c_sec, const char *c_reset) {
    size_t p_start = (pri_col > 0u) ? (size_t)(pri_col - 1u) : 0u;
    if (p_start > line_len) { p_start = line_len; }
    size_t p_w = (pri_len > 0u) ? (size_t)pri_len : 1u;
    if (p_start < line_len && p_start + p_w > line_len) { p_w = line_len - p_start; }
    if (p_w > 64u) { p_w = 64u; }

    size_t s_start = (sec_col > 0u) ? (size_t)(sec_col - 1u) : 0u;
    if (s_start > line_len) { s_start = line_len; }
    size_t s_w = (sec_len > 0u) ? (size_t)sec_len : 1u;
    if (s_start < line_len && s_start + s_w > line_len) { s_w = line_len - s_start; }
    if (s_w > 64u) { s_w = 64u; }

    /* Fast path for short lines (<= 80 cols) with single primary span: preserves tabs & exact layout */
    if (line_len <= ZEUS_DIAG_WINDOW_COLS && has_pri && !has_sec) {
        fprintf(out, "%5u | %s\n", line_no, line_buf);
        fputs("      | ", out);
        for (size_t i = 0u; i < p_start; i++) {
            fputc(line_buf[i] == '\t' ? '\t' : ' ', out);
        }
        fputs(c_caret, out);
        fputc('^', out);
        for (size_t i = 1u; i < p_w; i++) { fputc('~', out); }
        fputs(c_reset, out);
        fputc('\n', out);
        return;
    }

    /* Compute 80-column horizontal window (with "..." ellipsis when line exceeds 80 cols) */
    size_t win_start = 0u;
    size_t win_end = line_len;
    bool left_ell = false;
    bool right_ell = false;
    if (line_len > ZEUS_DIAG_WINDOW_COLS) {
        size_t focus_lo = has_pri ? p_start : s_start;
        size_t focus_hi = has_pri ? (p_start + p_w) : (s_start + s_w);
        if (has_pri && has_sec) {
            size_t lo2 = s_start < focus_lo ? s_start : focus_lo;
            size_t hi2 = (s_start + s_w) > focus_hi ? (s_start + s_w) : focus_hi;
            if (hi2 - lo2 <= 72u) {
                focus_lo = lo2;
                focus_hi = hi2;
            }
        }
        size_t avail = ZEUS_DIAG_WINDOW_COLS - 6u; /* 74 chars + up to 3 left + 3 right = 80 */
        size_t mid = focus_lo + (focus_hi - focus_lo) / 2u;
        win_start = (mid > avail / 2u) ? (mid - avail / 2u) : 0u;
        if (win_start > focus_lo) {
            win_start = (focus_lo > 4u) ? (focus_lo - 4u) : 0u;
        }
        win_end = win_start + avail;
        if (win_end > line_len) {
            win_end = line_len;
            win_start = (win_end > avail) ? (win_end - avail) : 0u;
        }
        left_ell = (win_start > 0u);
        right_ell = (win_end < line_len);
    }

    fprintf(out, "%5u | ", line_no);
    if (left_ell) { fputs("...", out); }
    for (size_t i = win_start; i < win_end; i++) {
        char ch = line_buf[i];
        if (line_len > ZEUS_DIAG_WINDOW_COLS && ch == '\t') { ch = ' '; }
        fputc(ch, out);
    }
    if (right_ell) { fputs("...", out); }
    fputc('\n', out);

    /* Build combined caret buffer for primary (^~~~) and secondary (----) on one line */
    uint8_t mark[96];
    memset(mark, 0, sizeof(mark));
    size_t prefix_off = left_ell ? 3u : 0u;
    size_t body_w = win_end - win_start;
    size_t max_col = 0u;

    if (has_sec && s_start + s_w > win_start && s_start <= win_end) {
        size_t a = (s_start > win_start) ? (s_start - win_start) : 0u;
        size_t b = (s_start + s_w < win_end) ? (s_start + s_w - win_start) : body_w;
        if (b <= a) { b = a + 1u; }
        for (size_t k = a; k < b && prefix_off + k < sizeof(mark); k++) {
            mark[prefix_off + k] = 1u;
            if (prefix_off + k + 1u > max_col) { max_col = prefix_off + k + 1u; }
        }
    }
    if (has_pri && p_start + p_w > win_start && p_start <= win_end) {
        size_t a = (p_start > win_start) ? (p_start - win_start) : 0u;
        size_t b = (p_start + p_w < win_end) ? (p_start + p_w - win_start) : body_w;
        if (b <= a) { b = a + 1u; }
        for (size_t k = a; k < b && prefix_off + k < sizeof(mark); k++) {
            mark[prefix_off + k] = (k == a) ? 2u : 3u;
            if (prefix_off + k + 1u > max_col) { max_col = prefix_off + k + 1u; }
        }
    }

    fputs("      | ", out);
    uint8_t cur_style = 0u;
    for (size_t k = 0u; k < max_col; k++) {
        uint8_t m = mark[k];
        uint8_t style = (m == 1u) ? 1u : ((m >= 2u) ? 2u : 0u);
        if (style != cur_style) {
            if (cur_style != 0u) { fputs(c_reset, out); }
            if (style == 1u) { fputs(c_sec, out); }
            else if (style == 2u) { fputs(c_caret, out); }
            cur_style = style;
        }
        if (m == 0u) {
            if (line_len <= ZEUS_DIAG_WINDOW_COLS && k >= prefix_off &&
                win_start + (k - prefix_off) < line_len &&
                line_buf[win_start + (k - prefix_off)] == '\t') {
                fputc('\t', out);
            } else {
                fputc(' ', out);
            }
        } else if (m == 1u) {
            fputc('-', out);
        } else if (m == 2u) {
            fputc('^', out);
        } else {
            fputc('~', out);
        }
    }
    if (cur_style != 0u) { fputs(c_reset, out); }
    if (has_sec && sec_label != NULL && sec_label[0] != '\0') {
        fprintf(out, " %s%s%s", c_sec, sec_label, c_reset);
    }
    fputc('\n', out);
}

void zeus_diag_print_ex(const ZeusDiag *diag, const ZeusDiagList *list, FILE *out) {
    ZEUS_ASSERT(diag != NULL);
    ZEUS_ASSERT(out != NULL);

    ZeusColorMode cmode = (list != NULL) ? list->color_mode : ZEUS_COLOR_AUTO;
    bool color = diag_use_color(cmode, out);

    const char *sev = "error";
    const char *sev_col = "\033[1;31m";
    switch (diag->severity) {
        case ZEUS_DIAG_NOTE:
            sev = "note";
            sev_col = "\033[1;36m";
            break;
        case ZEUS_DIAG_WARNING:
            sev = "warning";
            sev_col = "\033[1;35m";
            break;
        case ZEUS_DIAG_ERROR:
            sev = "error";
            sev_col = "\033[1;31m";
            break;
        case ZEUS_DIAG_FATAL:
            sev = "fatal error";
            sev_col = "\033[1;31m";
            break;
    }
    const char *c_bold  = color ? "\033[1m" : "";
    const char *c_sev   = color ? sev_col : "";
    const char *c_caret = color ? "\033[1;32m" : "";
    const char *c_sec   = color ? "\033[1;36m" : "";
    const char *c_reset = color ? "\033[0m" : "";

    uint32_t col = diag->loc.col > 0u ? diag->loc.col : 1u;
    if (diag->loc.filename != NULL && diag->loc.line > 0u) {
        fprintf(out, "%s%s:%u:%u:%s %s%s:%s %s%s%s\n",
                c_bold, diag->loc.filename, diag->loc.line, col, c_reset,
                c_sev, sev, c_reset,
                c_bold, diag->message, c_reset);
    } else if (diag->loc.filename != NULL) {
        fprintf(out, "%s%s:%s %s%s:%s %s%s%s\n",
                c_bold, diag->loc.filename, c_reset,
                c_sev, sev, c_reset,
                c_bold, diag->message, c_reset);
    } else {
        fprintf(out, "%szeus:%s %s%s:%s %s%s%s\n",
                c_bold, c_reset,
                c_sev, sev, c_reset,
                c_bold, diag->message, c_reset);
    }

    bool same_line_sec = false;
    if (diag->has_secondary && diag->loc.filename != NULL && diag->secondary.loc.filename != NULL &&
        diag->loc.line > 0u && diag->secondary.loc.line == diag->loc.line &&
        strcmp(diag->loc.filename, diag->secondary.loc.filename) == 0) {
        same_line_sec = true;
    }

    /* Render source snippet + multi-span caret underline (^~~~ / ----) with 80-col windowing */
    if (diag->loc.filename != NULL && diag->loc.line > 0u) {
        char line_buf[1024];
        size_t line_len = 0u;
        if (fetch_source_line(list, diag->loc.filename, diag->loc.line,
                              line_buf, sizeof(line_buf), &line_len) &&
            line_len > 0u) {
            uint32_t scol = same_line_sec
                                ? (diag->secondary.loc.col > 0u ? diag->secondary.loc.col : 1u)
                                : 0u;
            diag_render_snippet(out, diag->loc.line, line_buf, line_len,
                                true, col, diag->loc.length,
                                same_line_sec, scol, diag->secondary.loc.length,
                                same_line_sec ? diag->secondary.label : NULL,
                                c_caret, c_sec, c_reset);
        }
    }

    /* Render cross-line / cross-file secondary span if present */
    if (diag->has_secondary && !same_line_sec &&
        diag->secondary.loc.filename != NULL && diag->secondary.loc.line > 0u) {
        uint32_t scol = diag->secondary.loc.col > 0u ? diag->secondary.loc.col : 1u;
        fprintf(out, "%s%s:%u:%u:%s %snote:%s %s\n",
                c_bold, diag->secondary.loc.filename, diag->secondary.loc.line, scol, c_reset,
                c_sec, c_reset,
                (diag->secondary.label != NULL && diag->secondary.label[0] != '\0')
                    ? diag->secondary.label
                    : "related location");
        char sec_buf[1024];
        size_t sec_len = 0u;
        if (fetch_source_line(list, diag->secondary.loc.filename, diag->secondary.loc.line,
                              sec_buf, sizeof(sec_buf), &sec_len) &&
            sec_len > 0u) {
            diag_render_snippet(out, diag->secondary.loc.line, sec_buf, sec_len,
                                false, 0u, 0u,
                                true, scol, diag->secondary.loc.length,
                                NULL,
                                c_caret, c_sec, c_reset);
        }
    }
}

void zeus_diag_print(const ZeusDiag *diag, FILE *out) {
    zeus_diag_print_ex(diag, NULL, out);
}

size_t zeus_diag_list_format_text(const ZeusDiagList *list, char *buf, size_t cap) {
    if (buf != NULL && cap > 0u) {
        buf[0] = '\0';
    }
    if (list == NULL) {
        return 0u;
    }
    size_t total = 0u;
    for (size_t i = 0u; i < list->count; i++) {
        const ZeusDiag *d = &list->items[i];
        const char *sev = "error";
        switch (d->severity) {
            case ZEUS_DIAG_NOTE:    sev = "note"; break;
            case ZEUS_DIAG_WARNING: sev = "warning"; break;
            case ZEUS_DIAG_ERROR:   sev = "error"; break;
            case ZEUS_DIAG_FATAL:   sev = "fatal error"; break;
            default: break;
        }
        const char *fname = (d->loc.filename != NULL && d->loc.filename[0] != '\0')
                                ? d->loc.filename
                                : "<zeus>";
        const char *msg = d->message != NULL ? d->message : "";
        char *dst = (buf != NULL && total < cap) ? (buf + total) : NULL;
        size_t rem = (buf != NULL && total < cap) ? (cap - total) : 0u;
        int n = 0;
        if (d->loc.line > 0u) {
            n = snprintf(dst, rem, "%s:%u:%u: %s: %s\n",
                         fname, d->loc.line, d->loc.col > 0u ? d->loc.col : 1u, sev, msg);
        } else {
            n = snprintf(dst, rem, "%s: %s: %s\n", fname, sev, msg);
        }
        if (n > 0) {
            total += (size_t)n;
        }
    }
    if (buf != NULL && cap > 0u) {
        buf[total < cap ? total : (cap - 1u)] = '\0';
    }
    return total;
}

static void diag_json_ch(char *buf, size_t cap, size_t *total, char c) {
    if (buf != NULL && *total + 1u < cap) {
        buf[*total] = c;
    }
    (*total)++;
}

static void diag_json_raw(char *buf, size_t cap, size_t *total, const char *s) {
    if (s == NULL) { return; }
    for (const char *p = s; *p != '\0'; p++) {
        diag_json_ch(buf, cap, total, *p);
    }
}

static void diag_json_escaped(char *buf, size_t cap, size_t *total, const char *s) {
    diag_json_ch(buf, cap, total, '"');
    if (s != NULL) {
        for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
            unsigned char c = *p;
            if (c == '"') { diag_json_raw(buf, cap, total, "\\\""); }
            else if (c == '\\') { diag_json_raw(buf, cap, total, "\\\\"); }
            else if (c == '\b') { diag_json_raw(buf, cap, total, "\\b"); }
            else if (c == '\f') { diag_json_raw(buf, cap, total, "\\f"); }
            else if (c == '\n') { diag_json_raw(buf, cap, total, "\\n"); }
            else if (c == '\r') { diag_json_raw(buf, cap, total, "\\r"); }
            else if (c == '\t') { diag_json_raw(buf, cap, total, "\\t"); }
            else if (c < 0x20u) {
                char hex[8];
                (void)snprintf(hex, sizeof(hex), "\\u%04x", (unsigned)c);
                diag_json_raw(buf, cap, total, hex);
            } else {
                diag_json_ch(buf, cap, total, (char)c);
            }
        }
    }
    diag_json_ch(buf, cap, total, '"');
}

size_t zeus_diag_list_format_json(const ZeusDiagList *list, char *buf, size_t cap) {
    size_t total = 0u;
    diag_json_ch(buf, cap, &total, '[');
    if (list != NULL) {
        for (size_t i = 0u; i < list->count; i++) {
            const ZeusDiag *d = &list->items[i];
            if (i > 0u) { diag_json_ch(buf, cap, &total, ','); }
            const char *sev = "error";
            switch (d->severity) {
                case ZEUS_DIAG_NOTE:    sev = "note"; break;
                case ZEUS_DIAG_WARNING: sev = "warning"; break;
                case ZEUS_DIAG_ERROR:   sev = "error"; break;
                case ZEUS_DIAG_FATAL:   sev = "fatal"; break;
                default: break;
            }
            const char *fname = (d->loc.filename != NULL && d->loc.filename[0] != '\0')
                                    ? d->loc.filename
                                    : "<zeus>";
            const char *msg = d->message != NULL ? d->message : "";
            char code_buf[16];
            code_buf[0] = '\0';
            if (msg[0] == '[' && msg[1] == 'S' && msg[2] == 'C') {
                size_t k = 3u;
                while (msg[k] >= '0' && msg[k] <= '9' && k < 10u) { k++; }
                if (k > 3u && msg[k] == ']') {
                    size_t clen = k - 1u;
                    if (clen >= sizeof(code_buf)) { clen = sizeof(code_buf) - 1u; }
                    memcpy(code_buf, msg + 1u, clen);
                    code_buf[clen] = '\0';
                    msg += k + 1u;
                    if (*msg == ' ') { msg++; }
                }
            }
            char num_buf[64];
            diag_json_raw(buf, cap, &total, "{\"file\":");
            diag_json_escaped(buf, cap, &total, fname);
            (void)snprintf(num_buf, sizeof(num_buf), ",\"line\":%u,\"col\":%u,\"severity\":",
                           d->loc.line, d->loc.line > 0u ? (d->loc.col > 0u ? d->loc.col : 1u) : 0u);
            diag_json_raw(buf, cap, &total, num_buf);
            diag_json_escaped(buf, cap, &total, sev);
            diag_json_raw(buf, cap, &total, ",\"code\":");
            if (code_buf[0] != '\0') {
                diag_json_escaped(buf, cap, &total, code_buf);
            } else {
                diag_json_raw(buf, cap, &total, "null");
            }
            diag_json_raw(buf, cap, &total, ",\"message\":");
            diag_json_escaped(buf, cap, &total, msg);
            diag_json_ch(buf, cap, &total, '}');
        }
    }
    diag_json_ch(buf, cap, &total, ']');
    if (buf != NULL && cap > 0u) {
        buf[total < cap ? total : (cap - 1u)] = '\0';
    }
    return total;
}
