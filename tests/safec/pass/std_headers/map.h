/* safe-c-std compatible small open-addressed int->int map header (map.h) */
#ifndef SAFEC_STD_MAP_H
#define SAFEC_STD_MAP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>

typedef struct MapSlot {
    int key;
    int val;
    bool used;
} MapSlot;

typedef struct IntMap {
    MapSlot *_Owned _Nullable __counted_by_or_null(cap) slots;
    size_t cap;
} IntMap;

static inline int intmap_init(IntMap *m, size_t cap) {
    MapSlot *_Owned _Nullable old = _Take(m->slots);
    free(old);
    MapSlot *_Owned _Nullable s = calloc(cap, sizeof(MapSlot));
    if (!s) {
        _Set(m->slots, m->cap, NULL, 0u);
        return -1;
    }
    _Set(m->slots, m->cap, _Take(s), cap);
    return 0;
}

static inline int intmap_put(IntMap *m, int key, int val) {
    if (!m->slots || m->cap == 0u) { return -1; }
    size_t idx = (size_t)((unsigned int)key) % m->cap;
    for (size_t step = 0u; step < m->cap; step++) {
        size_t pos = (idx + step) % m->cap;
        if (!m->slots[pos].used || m->slots[pos].key == key) {
            m->slots[pos].key = key;
            m->slots[pos].val = val;
            m->slots[pos].used = true;
            return 0;
        }
    }
    return -1;
}

static inline bool intmap_get(const IntMap *m, int key, int *out) {
    if (!m->slots || m->cap == 0u) { return false; }
    size_t idx = (size_t)((unsigned int)key) % m->cap;
    for (size_t step = 0u; step < m->cap; step++) {
        size_t pos = (idx + step) % m->cap;
        if (!m->slots[pos].used) { return false; }
        if (m->slots[pos].key == key) {
            *out = m->slots[pos].val;
            return true;
        }
    }
    return false;
}

static inline void intmap_free(IntMap *_Empties m) {
    MapSlot *_Owned _Nullable s = _Take(m->slots);
    free(s);
    _Set(m->slots, m->cap, NULL, 0u);
}

#endif
