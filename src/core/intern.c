#include "core/intern.h"
#include "core/zeus_core.h"

#include <stdlib.h>
#include <string.h>

#define ZEUS_INTERN_INIT_CAP 8192u

uint32_t zeus_hash_bytes(const void *data, size_t len) {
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

static bool interner_grow(ZeusInterner *interner, size_t new_cap) {
    ZEUS_ASSERT(zeus_is_pow2_size(new_cap));
    size_t bytes = 0;
    if (!zeus_mul_size(new_cap, sizeof(ZeusInternEntry), &bytes)) {
        return false;
    }
    ZeusInternEntry *next = (ZeusInternEntry *)calloc(new_cap, sizeof(ZeusInternEntry));
    if (next == NULL) {
        return false;
    }

    size_t mask = new_cap - 1u;
    for (size_t i = 0; i < interner->cap; i++) {
        ZeusInternEntry e = interner->entries[i];
        if (e.hash == 0u) {
            continue;
        }
        size_t idx = (size_t)e.hash & mask;
        while (next[idx].hash != 0u) {
            idx = (idx + 1u) & mask;
        }
        next[idx] = e;
    }

    free(interner->entries);
    interner->entries = next;
    interner->cap = new_cap;
    return true;
}

void zeus_interner_init(ZeusInterner *interner, ZeusArena *arena) {
    ZEUS_ASSERT(interner != NULL);
    ZEUS_ASSERT(arena != NULL);
    interner->arena = arena;
    interner->entries = NULL;
    interner->cap = 0;
    interner->count = 0;
    memset(interner->single_char, 0, sizeof(interner->single_char));
}

void zeus_interner_reserve(ZeusInterner *interner, size_t min_cap) {
    if (interner == NULL || min_cap <= interner->cap) { return; }
    size_t cap = interner->cap != 0u ? interner->cap : ZEUS_INTERN_INIT_CAP;
    while (cap < min_cap) {
        size_t next = 0u;
        if (!zeus_mul_size(cap, 2u, &next)) { return; }
        cap = next;
    }
    (void)interner_grow(interner, cap);
}

void zeus_interner_free(ZeusInterner *interner) {
    if (interner == NULL) {
        return;
    }
    free(interner->entries);
    interner->entries = NULL;
    interner->cap = 0;
    interner->count = 0;
    memset(interner->single_char, 0, sizeof(interner->single_char));
}

ZeusStr zeus_intern_n_hashed(ZeusInterner *interner, const char *s, size_t len, uint32_t hash) {
    ZEUS_ASSERT(interner != NULL);
    ZeusStr empty = {NULL, 0u, 0u};

    if (len == 1u && s != NULL && (unsigned char)s[0] < 128u) {
        unsigned char ch = (unsigned char)s[0];
        if (interner->single_char[ch].ptr != NULL) {
            return interner->single_char[ch];
        }
        char *copy = zeus_arena_strndup(interner->arena, s, 1u);
        if (copy == NULL) { return empty; }
        ZeusStr out = {copy, 1u, hash != 0u ? hash : zeus_hash_bytes(s, 1u)};
        interner->single_char[ch] = out;
        return out;
    }

    if (len > UINT32_MAX) {
        return empty;
    }
    if (len > 0 && s == NULL) {
        return empty;
    }

    if (interner->cap == 0) {
        if (!interner_grow(interner, ZEUS_INTERN_INIT_CAP)) {
            return empty;
        }
    } else if ((interner->count + 1u) * 2u >= interner->cap) {
        size_t new_cap = 0;
        if (!zeus_mul_size(interner->cap, 2u, &new_cap) || !interner_grow(interner, new_cap)) {
            return empty;
        }
    }

    if (hash == 0u) {
        hash = zeus_hash_bytes(len > 0 ? s : "", len);
    }
    size_t mask = interner->cap - 1u;
    size_t idx = (size_t)hash & mask;

    for (;;) {
        ZeusInternEntry *slot = &interner->entries[idx];
        if (slot->hash == 0u) {
            char *copy = zeus_arena_strndup(interner->arena, s != NULL ? s : "", len);
            if (copy == NULL) {
                return empty;
            }
            slot->ptr = copy;
            slot->len = (uint32_t)len;
            slot->hash = hash;
            interner->count++;
            ZeusStr out = {slot->ptr, slot->len, slot->hash};
            return out;
        }
        if (slot->hash == hash && slot->len == (uint32_t)len &&
            zeus_bytes_eq_inline(slot->ptr, s, len)) {
            ZeusStr out = {slot->ptr, slot->len, slot->hash};
            return out;
        }
        idx = (idx + 1u) & mask;
    }
}

ZeusStr zeus_intern_n(ZeusInterner *interner, const char *s, size_t len) {
    if (len == 1u && s != NULL && (unsigned char)s[0] < 128u) {
        unsigned char ch = (unsigned char)s[0];
        if (interner->single_char[ch].ptr != NULL) {
            return interner->single_char[ch];
        }
    }
    return zeus_intern_n_hashed(interner, s, len, 0u);
}

ZeusStr zeus_intern(ZeusInterner *interner, const char *s) {
    ZEUS_ASSERT(s != NULL);
    return zeus_intern_n(interner, s, strlen(s));
}
