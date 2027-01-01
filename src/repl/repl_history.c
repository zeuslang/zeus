#include "repl/repl_history.h"
#include "core/buf.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <sys/stat.h>
#else
#include <direct.h>
#endif

static char *hist_strdup(const char *s) {
    if (s == NULL) { return NULL; }
    size_t n = strlen(s);
    char *p = (char *)malloc(n + 1u);
    if (p != NULL) { memcpy(p, s, n + 1u); }
    return p;
}

static void ensure_parent_dir(const char *path) {
    const char *slash = strrchr(path, '/');
#if defined(_WIN32)
    const char *bslash = strrchr(path, '\\');
    if (bslash != NULL && (slash == NULL || bslash > slash)) { slash = bslash; }
#endif
    if (slash == NULL || slash == path) { return; }
    size_t dlen = (size_t)(slash - path);
    char *dir = (char *)malloc(dlen + 1u);
    if (dir == NULL) { return; }
    memcpy(dir, path, dlen);
    dir[dlen] = '\0';
    for (size_t i = 1u; i < dlen; i++) {
        if (dir[i] == '/'
#if defined(_WIN32)
            || dir[i] == '\\'
#endif
        ) {
#if defined(_WIN32)
            if (i == 2u && dir[1] == ':') { continue; }
            dir[i] = '\0';
            (void)_mkdir(dir);
            dir[i] = '\\';
#else
            dir[i] = '\0';
            (void)mkdir(dir, 0700);
            dir[i] = '/';
#endif
        }
    }
#if defined(_WIN32)
    (void)_mkdir(dir);
#else
    (void)mkdir(dir, 0700);
#endif
    free(dir);
}

char *zeus_repl_history_default_path(void) {
    const char *xdg = getenv("XDG_STATE_HOME");
    if (xdg != NULL && xdg[0] != '\0') {
        size_t n = strlen(xdg) + 16u;
        char *p = (char *)malloc(n);
        if (p != NULL) { (void)snprintf(p, n, "%s/zeus/history", xdg); }
        return p;
    }
    const char *home = getenv("HOME");
#if defined(_WIN32)
    if (home == NULL || home[0] == '\0') { home = getenv("USERPROFILE"); }
    if (home != NULL && home[0] != '\0') {
        size_t n = strlen(home) + 20u;
        char *p = (char *)malloc(n);
        if (p != NULL) { (void)snprintf(p, n, "%s\\.zeus_history", home); }
        return p;
    }
#else
    if (home != NULL && home[0] != '\0') {
        size_t n = strlen(home) + 20u;
        char *p = (char *)malloc(n);
        if (p != NULL) { (void)snprintf(p, n, "%s/.zeus_history", home); }
        return p;
    }
#endif
    return NULL;
}

void zeus_repl_history_init(ZeusReplHistory *h, const char *path) {
    if (h == NULL) { return; }
    memset(h, 0, sizeof(*h));
    h->max_entries = ZEUS_REPL_HISTORY_MAX;
    h->path = (path != NULL) ? hist_strdup(path) : zeus_repl_history_default_path();
}

void zeus_repl_history_free(ZeusReplHistory *h) {
    if (h == NULL) { return; }
    for (size_t i = 0u; i < h->count; i++) { free(h->entries[i]); }
    free(h->entries);
    free(h->path);
    memset(h, 0, sizeof(*h));
}

void zeus_repl_history_clear(ZeusReplHistory *h) {
    if (h == NULL) { return; }
    for (size_t i = 0u; i < h->count; i++) { free(h->entries[i]); }
    h->count = 0u;
}

void zeus_repl_history_add(ZeusReplHistory *h, const char *entry) {
    if (h == NULL || entry == NULL) { return; }
    const char *s = entry;
    while (*s != '\0' && isspace((unsigned char)*s)) { s++; }
    if (*s == '\0') { return; }
    size_t len = strlen(entry);
    while (len > 0u && (entry[len - 1u] == '\n' || entry[len - 1u] == '\r')) { len--; }
    if (len == 0u) { return; }

    /* Dedup consecutive identical entries */
    if (h->count > 0u && strlen(h->entries[h->count - 1u]) == len &&
        memcmp(h->entries[h->count - 1u], entry, len) == 0) {
        return;
    }

    char *copy = (char *)malloc(len + 1u);
    if (copy == NULL) { return; }
    memcpy(copy, entry, len);
    copy[len] = '\0';

    if (h->count >= h->max_entries) {
        free(h->entries[0]);
        memmove(&h->entries[0], &h->entries[1], (h->count - 1u) * sizeof(char *));
        h->entries[h->count - 1u] = copy;
        return;
    }
    if (h->count == h->cap) {
        size_t nc = h->cap == 0u ? 64u : h->cap * 2u;
        char **ne = (char **)realloc(h->entries, nc * sizeof(char *));
        if (ne == NULL) { free(copy); return; }
        h->entries = ne;
        h->cap = nc;
    }
    h->entries[h->count++] = copy;
}

#define ZEUS_REPL_HIST_MAX_LINE (64u * 1024u)

static void hist_commit_escaped_line(ZeusReplHistory *h, const ZeusBuf *line) {
    if (line->len == 0u) { return; }
    ZeusBuf dec;
    zeus_buf_init(&dec);
    for (size_t i = 0u; i < line->len; i++) {
        if (line->data[i] == '\\' && i + 1u < line->len) {
            uint8_t nx = line->data[i + 1u];
            if (nx == 'n') { (void)zeus_buf_push_u8(&dec, '\n'); i++; continue; }
            if (nx == '\\') { (void)zeus_buf_push_u8(&dec, '\\'); i++; continue; }
        }
        (void)zeus_buf_push_u8(&dec, line->data[i]);
    }
    (void)zeus_buf_push_u8(&dec, 0u);
    zeus_repl_history_add(h, (const char *)dec.data);
    zeus_buf_free(&dec);
}

bool zeus_repl_history_load(ZeusReplHistory *h) {
    if (h == NULL || h->path == NULL) { return false; }
    FILE *fp = fopen(h->path, "rb");
    if (fp == NULL) { return false; }

    ZeusBuf line;
    zeus_buf_init(&line);
    bool oversized = false;
    int ch;
    while ((ch = fgetc(fp)) != EOF) {
        if (ch == '\n') {
            if (!oversized && line.len > 0u) {
                hist_commit_escaped_line(h, &line);
            }
            zeus_buf_clear(&line);
            oversized = false;
        } else if (ch != '\r' && ch != '\0') {
            if (line.len < ZEUS_REPL_HIST_MAX_LINE) {
                (void)zeus_buf_push_u8(&line, (uint8_t)ch);
            } else {
                oversized = true;
            }
        }
    }
    if (!oversized && line.len > 0u) {
        hist_commit_escaped_line(h, &line);
    }
    zeus_buf_free(&line);
    fclose(fp);
    return true;
}

bool zeus_repl_history_save(const ZeusReplHistory *h) {
    if (h == NULL || h->path == NULL) { return false; }
    ensure_parent_dir(h->path);

    size_t plen = strlen(h->path);
    char *tmp = (char *)malloc(plen + 16u);
    if (tmp == NULL) { return false; }
    (void)snprintf(tmp, plen + 16u, "%s.tmp", h->path);

    FILE *fp = fopen(tmp, "wb");
    if (fp == NULL) { free(tmp); return false; }
    for (size_t i = 0u; i < h->count; i++) {
        const char *s = h->entries[i];
        for (size_t j = 0u; s[j] != '\0'; j++) {
            if (s[j] == '\\') { fputs("\\\\", fp); }
            else if (s[j] == '\n') { fputs("\\n", fp); }
            else { fputc((unsigned char)s[j], fp); }
        }
        fputc('\n', fp);
    }
    bool ok = (fclose(fp) == 0);
#if !defined(_WIN32)
    if (ok) { (void)chmod(tmp, 0600); }
    if (ok) { ok = (rename(tmp, h->path) == 0); }
#else
    if (ok) {
        (void)remove(h->path);
        ok = (rename(tmp, h->path) == 0);
    }
#endif
    if (!ok) { (void)remove(tmp); }
    free(tmp);
    return ok;
}

size_t zeus_repl_history_prefix_prev(const ZeusReplHistory *h, size_t from_idx,
                                    const char *prefix, size_t prefix_len) {
    if (h == NULL || h->count == 0u) { return (size_t)-1; }
    size_t i = (from_idx > h->count) ? h->count : from_idx;
    while (i > 0u) {
        i--;
        if (prefix_len == 0u || strncmp(h->entries[i], prefix, prefix_len) == 0) {
            return i;
        }
    }
    return (size_t)-1;
}

size_t zeus_repl_history_prefix_next(const ZeusReplHistory *h, size_t from_idx,
                                    const char *prefix, size_t prefix_len) {
    if (h == NULL || h->count == 0u) { return (size_t)-1; }
    for (size_t i = from_idx + 1u; i < h->count; i++) {
        if (prefix_len == 0u || strncmp(h->entries[i], prefix, prefix_len) == 0) {
            return i;
        }
    }
    return (size_t)-1;
}

size_t zeus_repl_history_reverse_search(const ZeusReplHistory *h, size_t from_idx,
                                       const char *needle) {
    if (h == NULL || h->count == 0u || needle == NULL) { return (size_t)-1; }
    size_t i = (from_idx >= h->count) ? h->count : (from_idx + 1u);
    while (i > 0u) {
        i--;
        if (needle[0] == '\0' || strstr(h->entries[i], needle) != NULL) {
            return i;
        }
    }
    return (size_t)-1;
}

const char *zeus_repl_history_ghost(const ZeusReplHistory *h, const char *line, size_t len) {
    if (h == NULL || line == NULL || len == 0u) { return NULL; }
    /* Single-line ghost suggestion only */
    if (memchr(line, '\n', len) != NULL) { return NULL; }
    for (size_t i = h->count; i > 0u; i--) {
        const char *e = h->entries[i - 1u];
        if (strchr(e, '\n') != NULL) { continue; }
        size_t elen = strlen(e);
        if (elen > len && memcmp(e, line, len) == 0) {
            return e + len;
        }
    }
    return NULL;
}

char *zeus_repl_history_format(const ZeusReplHistory *h, size_t limit) {
    ZeusBuf b;
    zeus_buf_init(&b);
    if (h == NULL || h->count == 0u) {
        (void)zeus_buf_push_str(&b, "(empty history)\n");
        (void)zeus_buf_push_u8(&b, 0u);
        return (char *)b.data;
    }
    size_t start = (limit > 0u && h->count > limit) ? (h->count - limit) : 0u;
    for (size_t i = start; i < h->count; i++) {
        char num[32];
        (void)snprintf(num, sizeof(num), "%4zu  ", i + 1u);
        (void)zeus_buf_push_str(&b, num);
        const char *s = h->entries[i];
        for (size_t j = 0u; s[j] != '\0'; j++) {
            if (s[j] == '\n') { (void)zeus_buf_push_str(&b, " \\n "); }
            else { (void)zeus_buf_push_u8(&b, (uint8_t)s[j]); }
        }
        (void)zeus_buf_push_u8(&b, '\n');
    }
    (void)zeus_buf_push_u8(&b, 0u);
    return (char *)b.data;
}
