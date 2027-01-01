/* safe-c-std compatible typed growable vector header (vec.h) */
#ifndef SAFEC_STD_VEC_H
#define SAFEC_STD_VEC_H

#include <stdlib.h>
#include <stddef.h>

typedef struct IntVec {
    int *_Owned _Nullable __counted_by_or_null(cap) data;
    size_t len;
    size_t cap;
} IntVec;

static inline int intvec_push(IntVec *v, int val) {
    if (v->len == v->cap) {
        size_t new_cap = (v->cap == 0u) ? 8u : (v->cap * 2u);
        int *_Owned _Nullable old = _Take(v->data);
        int *_Owned _Nullable nd = realloc(old, new_cap * sizeof(int));
        if (!nd) {
            _Set(v->data, v->cap, _Take(old), v->cap);
            return -1;
        }
        _Set(v->data, v->cap, _Take(nd), new_cap);
    }
    if (v->data && v->len < v->cap) {
        v->data[v->len] = val;
        v->len++;
        return 0;
    }
    return -1;
}

static inline void intvec_free(IntVec *_Empties v) {
    int *_Owned _Nullable d = _Take(v->data);
    free(d);
    _Set(v->data, v->cap, NULL, 0u);
    v->len = 0u;
}

#endif
