#ifndef ZEUS_INTERN_H
#define ZEUS_INTERN_H

#include "core/arena.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef struct ZeusStr {
    const char *ptr;
    uint32_t len;
    uint32_t hash;
} ZeusStr;

typedef struct ZeusInternEntry {
    const char *ptr;
    uint32_t len;
    uint32_t hash;
} ZeusInternEntry;

typedef struct ZeusInterner {
    ZeusArena *arena;
    ZeusInternEntry *entries;
    size_t cap;
    size_t count;
    ZeusStr single_char[128]; /* O(1) cache for 1-byte identifiers (a, b, i, j, k, s, ...) */
} ZeusInterner;

void zeus_interner_init(ZeusInterner *interner, ZeusArena *arena);
void zeus_interner_reserve(ZeusInterner *interner, size_t min_cap);
void zeus_interner_free(ZeusInterner *interner);

/* Intern a byte slice (always stored NUL-terminated). Returns empty ZeusStr on OOM. */
ZeusStr zeus_intern_n(ZeusInterner *interner, const char *s, size_t len);
ZeusStr zeus_intern_n_hashed(ZeusInterner *interner, const char *s, size_t len, uint32_t hash);
ZeusStr zeus_intern(ZeusInterner *interner, const char *s);

/* Compute 32-bit non-zero hash for a byte slice. */
uint32_t zeus_hash_bytes(const void *data, size_t len);

/* Inline byte equality avoiding dynamic memcmp calls for short identifiers (zero UB). */
static inline bool zeus_bytes_eq_inline(const char *a, const char *b, size_t len) {
    if (len <= 8u) {
        if (len == 8u) {
            uint64_t x = 0u, y = 0u;
            memcpy(&x, a, 8u);
            memcpy(&y, b, 8u);
            return x == y;
        }
        size_t i = 0u;
        if (len >= 4u) {
            uint32_t x = 0u, y = 0u;
            memcpy(&x, a, 4u);
            memcpy(&y, b, 4u);
            if (x != y) { return false; }
            i = 4u;
        }
        while (i < len) {
            if (a[i] != b[i]) { return false; }
            i++;
        }
        return true;
    }
    if (len <= 16u) {
        uint64_t x0 = 0u, y0 = 0u, x1 = 0u, y1 = 0u;
        memcpy(&x0, a, 8u);
        memcpy(&y0, b, 8u);
        memcpy(&x1, a + len - 8u, 8u);
        memcpy(&y1, b + len - 8u, 8u);
        return x0 == y0 && x1 == y1;
    }
    return memcmp(a, b, len) == 0;
}

/* Inline O(1) fast path for already-interned identifiers (2-probe, 97%+ hit rate). */
static inline ZeusStr zeus_intern_n_fast(ZeusInterner *interner, const char *s, size_t len,
                                       uint32_t hash) {
    if (len == 1u && (unsigned char)s[0] < 128u) {
        ZeusStr sc = interner->single_char[(unsigned char)s[0]];
        if (sc.ptr != NULL) {
            return sc;
        }
    } else if (interner->cap != 0u) {
        size_t mask = interner->cap - 1u;
        size_t idx = (size_t)hash & mask;
        ZeusInternEntry e = interner->entries[idx];
        if (e.hash == hash && e.len == (uint32_t)len && zeus_bytes_eq_inline(e.ptr, s, len)) {
            ZeusStr out = {e.ptr, e.len, e.hash};
            return out;
        }
        if (e.hash != 0u) {
            size_t idx2 = (idx + 1u) & mask;
            ZeusInternEntry e2 = interner->entries[idx2];
            if (e2.hash == hash && e2.len == (uint32_t)len && zeus_bytes_eq_inline(e2.ptr, s, len)) {
                ZeusStr out = {e2.ptr, e2.len, e2.hash};
                return out;
            }
        }
    }
    return zeus_intern_n_hashed(interner, s, len, hash);
}

static inline uint32_t zeus_hash_bytes_inline(const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = UINT64_C(0x9e3779b97f4a7c15) ^ ((uint64_t)len * UINT64_C(0xbf58476d1ce4e5b9));
    size_t i = 0u;
    while (i + 8u <= len) {
        uint64_t w = 0u;
        memcpy(&w, p + i, 8u);
        h ^= w;
        h *= UINT64_C(0x9e3779b185ebca87);
        h ^= h >> 29;
        i += 8u;
    }
    if (i + 4u <= len) {
        uint32_t w32 = 0u;
        memcpy(&w32, p + i, 4u);
        h ^= (uint64_t)w32;
        h *= UINT64_C(0x9e3779b185ebca87);
        i += 4u;
    }
    while (i < len) {
        h ^= (uint64_t)p[i++];
        h *= UINT64_C(0x100000001b3);
    }
    h ^= h >> 33;
    h *= UINT64_C(0xff51afd7ed558ccd);
    uint32_t h32 = (uint32_t)(h ^ (h >> 32));
    return h32 == 0u ? 1u : h32;
}

#endif /* ZEUS_INTERN_H */
