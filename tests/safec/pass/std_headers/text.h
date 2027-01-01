/* safe-c-std compatible owned string / text view header (text.h) */
#ifndef SAFEC_STD_TEXT_H
#define SAFEC_STD_TEXT_H

#include <stddef.h>
#include <stdlib.h>
#include <string.h>

typedef struct _View StrView {
    const char *__counted_by(len) ptr;
    size_t len;
} StrView;

typedef struct Text {
    char *_Owned _Nullable __counted_by_or_null(cap) buf;
    size_t len;
    size_t cap;
} Text;

static inline StrView strview_from_cstr(const char *__null_terminated s) {
    size_t n = strlen(s);
    const char *__bidi_indexable bi = __null_terminated_to_indexable(s);
    StrView sv;
    sv.ptr = bi, sv.len = n;
    return sv;
}

static inline int text_append_char(Text *t, char ch) {
    if (t->len + 1u >= t->cap) {
        size_t nc = (t->cap == 0u) ? 16u : (t->cap * 2u);
        char *_Owned _Nullable old = _Take(t->buf);
        char *_Owned _Nullable nb = realloc(old, nc);
        if (!nb) {
            _Set(t->buf, t->cap, _Take(old), t->cap);
            return -1;
        }
        _Set(t->buf, t->cap, _Take(nb), nc);
    }
    if (t->buf && t->len + 1u < t->cap) {
        t->buf[t->len] = ch;
        t->len++;
        t->buf[t->len] = '\0';
        return 0;
    }
    return -1;
}

static inline void text_free(Text *_Empties t) {
    char *_Owned _Nullable b = _Take(t->buf);
    free(b);
    _Set(t->buf, t->cap, NULL, 0u);
    t->len = 0u;
}

#endif
