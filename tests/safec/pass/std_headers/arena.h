/* safe-c-std compatible bump arena header (arena.h) */
#ifndef SAFEC_STD_ARENA_H
#define SAFEC_STD_ARENA_H

#include <stddef.h>
#include <stdlib.h>

typedef struct Arena {
    unsigned char *_Owned _Nullable __counted_by_or_null(cap) mem;
    size_t used;
    size_t cap;
} Arena;

static inline int arena_init(Arena *a, size_t cap) {
    unsigned char *_Owned _Nullable old = _Take(a->mem);
    free(old);
    unsigned char *_Owned _Nullable m = calloc(1u, cap);
    if (!m) {
        _Set(a->mem, a->cap, NULL, 0u);
        a->used = 0u;
        return -1;
    }
    _Set(a->mem, a->cap, _Take(m), cap);
    a->used = 0u;
    return 0;
}

static inline void arena_reset(Arena *_Resets_pool a) {
    a->used = 0u;
}

static inline void arena_free(Arena *_Empties a) {
    unsigned char *_Owned _Nullable m = _Take(a->mem);
    free(m);
    _Set(a->mem, a->cap, NULL, 0u);
    a->used = 0u;
}

#endif
