#include "core/arena.h"
#include "core/zeus_core.h"

#include <stdalign.h>
#include <stdlib.h>
#include <string.h>

#if ZEUS_ARENA_ASAN
#include <sanitizer/asan_interface.h>
#endif

#if ZEUS_ARENA_VALGRIND
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wpedantic"
#pragma GCC diagnostic ignored "-Wconversion"
#pragma GCC diagnostic ignored "-Wsign-conversion"
#endif
#include <valgrind/memcheck.h>
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif
#endif

#define ZEUS_ARENA_DEFAULT_SLAB (64u * 1024u)
#define ZEUS_ARENA_MAX_SLAB (1u * 1024u * 1024u)

#define ZEUS_ARENA_POISON_UNINIT 0xAA
#define ZEUS_ARENA_POISON_FREE   0xDE

#if ZEUS_ARENA_ASAN || ZEUS_ARENA_VALGRIND
#define ZEUS_ARENA_REDZONE 8u
#else
#define ZEUS_ARENA_REDZONE 0u
#endif

struct ZeusArenaSlab {
    ZeusArenaSlab *next;
    size_t cap;
    size_t used;
    uint8_t *data;
};

#if ZEUS_ARENA_POISON
static inline void arena_mark_noaccess(void *ptr, size_t len) {
    if (len == 0u) {
        return;
    }
#if ZEUS_ARENA_ASAN
    ASAN_POISON_MEMORY_REGION(ptr, len);
#endif
#if ZEUS_ARENA_VALGRIND
#if defined(__GNUC__) || defined(__clang__)
    __extension__ ({ (void)VALGRIND_MAKE_MEM_NOACCESS(ptr, len); });
#else
    (void)VALGRIND_MAKE_MEM_NOACCESS(ptr, len);
#endif
#endif
    (void)ptr;
    (void)len;
}

static inline void arena_mark_undefined(void *ptr, size_t len) {
    if (len == 0u) {
        return;
    }
#if ZEUS_ARENA_ASAN
    ASAN_UNPOISON_MEMORY_REGION(ptr, len);
#endif
#if ZEUS_ARENA_VALGRIND
#if defined(__GNUC__) || defined(__clang__)
    __extension__ ({ (void)VALGRIND_MAKE_MEM_UNDEFINED(ptr, len); });
#else
    (void)VALGRIND_MAKE_MEM_UNDEFINED(ptr, len);
#endif
#endif
    (void)ptr;
    (void)len;
}
#endif

static inline void arena_poison_uninit(void *ptr, size_t len, size_t size_up8) {
#if ZEUS_ARENA_ASAN
    ASAN_UNPOISON_MEMORY_REGION(ptr, len);
    if (size_up8 > len) {
        ASAN_POISON_MEMORY_REGION((uint8_t *)ptr + len, size_up8 - len);
    }
#else
    (void)size_up8;
#endif
#if ZEUS_ARENA_VALGRIND
    arena_mark_undefined(ptr, len);
#endif
#if ZEUS_ARENA_POISON
    if (len > 0u) {
        memset(ptr, ZEUS_ARENA_POISON_UNINIT, len);
    }
#endif
#if ZEUS_ARENA_VALGRIND
    /* Re-mark undefined AFTER filling 0xAA so Valgrind catches reads of uninit arena memory. */
    arena_mark_undefined(ptr, len);
#endif
    (void)ptr;
    (void)len;
}

static ZeusArenaSlab *arena_new_slab(size_t payload_cap, size_t align) {
    size_t hdr_aligned = 0;
    size_t data_align = align > alignof(max_align_t) ? align : alignof(max_align_t);
    if (data_align < 8u) {
        data_align = 8u;
    }
    if (!zeus_align_up_size(sizeof(ZeusArenaSlab), data_align, &hdr_aligned)) {
        return NULL;
    }

    /* Extra padding guarantees we can align data pointer even if malloc aligns only to max_align_t */
    size_t extra = data_align > alignof(max_align_t) ? data_align : 0u;
    size_t total = 0;
    if (!zeus_add_size(hdr_aligned, payload_cap, &total) || !zeus_add_size(total, extra, &total)) {
        return NULL;
    }

    uint8_t *raw = (uint8_t *)malloc(total);
    if (raw == NULL) {
        return NULL;
    }

    ZeusArenaSlab *slab = (ZeusArenaSlab *)(void *)raw;
    uintptr_t base_addr = (uintptr_t)(raw + sizeof(ZeusArenaSlab));
    uintptr_t aligned_addr = (base_addr + (uintptr_t)(data_align - 1u)) & ~(uintptr_t)(data_align - 1u);

    slab->next = NULL;
    slab->cap = payload_cap;
    slab->used = 0;
    slab->data = (uint8_t *)aligned_addr;
#if ZEUS_ARENA_POISON
    memset(slab->data, ZEUS_ARENA_POISON_FREE, slab->cap);
    arena_mark_noaccess(slab->data, slab->cap);
#endif
    return slab;
}

static void arena_free_slab(ZeusArenaSlab *slab) {
#if ZEUS_ARENA_POISON
    if (slab->used > 0u) {
        size_t clear_len = slab->used <= slab->cap ? slab->used : slab->cap;
        arena_mark_undefined(slab->data, clear_len);
        memset(slab->data, ZEUS_ARENA_POISON_FREE, clear_len);
    }
    /* Unpoison the entire slab before returning to malloc so ASan shadow stays clean. */
    arena_mark_undefined(slab->data, slab->cap);
#endif
    free(slab);
}

void zeus_arena_init(ZeusArena *arena, size_t default_slab_size) {
    ZEUS_ASSERT(arena != NULL);
    arena->head = NULL;
    arena->current = NULL;
    arena->cur_ptr = NULL;
    arena->cur_end = NULL;
    arena->default_slab_size = default_slab_size != 0 ? default_slab_size : ZEUS_ARENA_DEFAULT_SLAB;
    arena->total_allocated = 0;
    arena->total_used = 0;
}

void zeus_arena_free(ZeusArena *arena) {
    if (arena == NULL) {
        return;
    }
    if (arena->current != NULL && arena->cur_ptr != NULL) {
        arena->current->used = (size_t)(arena->cur_ptr - arena->current->data);
    }
    ZeusArenaSlab *slab = arena->head;
    while (slab != NULL) {
        ZeusArenaSlab *next = slab->next;
        arena_free_slab(slab);
        slab = next;
    }
    arena->head = NULL;
    arena->current = NULL;
    arena->cur_ptr = NULL;
    arena->cur_end = NULL;
    arena->total_allocated = 0;
    arena->total_used = 0;
}

void zeus_arena_reset(ZeusArena *arena) {
    ZEUS_ASSERT(arena != NULL);
    if (arena->head == NULL) {
        arena->current = NULL;
        arena->cur_ptr = NULL;
        arena->cur_end = NULL;
        arena->total_allocated = 0;
        arena->total_used = 0;
        return;
    }
    if (arena->current != NULL && arena->cur_ptr != NULL) {
        arena->current->used = (size_t)(arena->cur_ptr - arena->current->data);
    }

    /* Keep the single largest slab <= ZEUS_ARENA_MAX_SLAB (1 MiB) so arenas that grow
     * past their initial slab stay warm across resets with zero malloc/VirtualAlloc
     * churn, while giant spike slabs (> 1 MiB) are still released immediately. */
    ZeusArenaSlab *keep = NULL;
    for (ZeusArenaSlab *s = arena->head; s != NULL; s = s->next) {
        if (s->cap <= ZEUS_ARENA_MAX_SLAB &&
            (keep == NULL || s->cap > keep->cap)) {
            keep = s;
        }
    }
    ZeusArenaSlab *slab = arena->head;
    while (slab != NULL) {
        ZeusArenaSlab *next = slab->next;
        if (slab != keep) {
            arena_free_slab(slab);
        }
        slab = next;
    }
    if (keep == NULL) {
        arena->head = NULL;
        arena->current = NULL;
        arena->cur_ptr = NULL;
        arena->cur_end = NULL;
        arena->total_allocated = 0;
        arena->total_used = 0;
        return;
    }
#if ZEUS_ARENA_POISON
    if (keep->used > 0u) {
        size_t reset_len = keep->used <= keep->cap ? keep->used : keep->cap;
        arena_mark_undefined(keep->data, reset_len);
        memset(keep->data, ZEUS_ARENA_POISON_FREE, reset_len);
        arena_mark_noaccess(keep->data, reset_len);
    }
#endif
    keep->next = NULL;
    keep->used = 0;
    arena->head = keep;
    arena->current = keep;
    arena->cur_ptr = keep->data;
    arena->cur_end = keep->data + keep->cap;
    arena->total_allocated = keep->cap;
    arena->total_used = 0;
}

void *zeus_arena_alloc_aligned(ZeusArena *arena, size_t size, size_t align) {
    ZEUS_ASSERT(arena != NULL);
    if (align == 0) {
        align = alignof(max_align_t);
    }
    if (!zeus_is_pow2_size(align)) {
        return NULL;
    }
    if (size == 0) {
        size = 1;
    }

    size_t eff_align = align;
    size_t size_up8 = size;
    size_t rz = ZEUS_ARENA_REDZONE;
#if ZEUS_ARENA_ASAN || ZEUS_ARENA_VALGRIND
    if (eff_align < 8u) {
        eff_align = 8u;
    }
    if (!zeus_align_up_size(size, 8u, &size_up8)) {
        return NULL;
    }
#endif

    size_t alloc_span = 0;
    if (!zeus_add_size(size_up8, rz, &alloc_span)) {
        return NULL;
    }

    if (arena->current != NULL) {
        ZeusArenaSlab *cur = arena->current;
        if (arena->cur_ptr != NULL) {
            cur->used = (size_t)(arena->cur_ptr - cur->data);
        }
        /* Reserve a leading redzone before the very first allocation in a slab so
         * underflows below offset 0 are caught just like intra-slab overflows. */
        size_t base_off = (cur->used == 0u) ? rz : cur->used;
        if (base_off <= cur->cap) {
            uintptr_t cur_ptr = (uintptr_t)(cur->data + base_off);
            uintptr_t mask = (uintptr_t)(eff_align - 1u);
            if (cur_ptr <= UINTPTR_MAX - mask) {
                uintptr_t aligned_ptr = (cur_ptr + mask) & ~mask;
                size_t lead_pad = (size_t)(aligned_ptr - (uintptr_t)(cur->data + cur->used));
                size_t need = 0;
                if (zeus_add_size(lead_pad, alloc_span, &need) && need <= cur->cap - cur->used) {
                    cur->used += need;
                    arena->cur_ptr = cur->data + cur->used;
                    arena->total_used += need;
                    arena_poison_uninit((void *)aligned_ptr, size, size_up8);
                    return (void *)aligned_ptr;
                }
            }
        }
    }

    size_t lead = (rz > 0u) ? (eff_align > rz ? eff_align : rz) : 0u;
    size_t min_cap = 0;
    if (!zeus_add_size(lead, alloc_span, &min_cap)) {
        return NULL;
    }

    size_t next_cap = arena->default_slab_size;
    if (arena->current != NULL && arena->current->cap < ZEUS_ARENA_MAX_SLAB) {
        size_t doubled = 0;
        if (zeus_mul_size(arena->current->cap, 2u, &doubled)) {
            next_cap = doubled > ZEUS_ARENA_MAX_SLAB ? ZEUS_ARENA_MAX_SLAB : doubled;
        }
    }
    if (next_cap < min_cap) {
        next_cap = min_cap;
    }
#if ZEUS_ARENA_ASAN || ZEUS_ARENA_VALGRIND
    size_t cap_aligned = 0;
    if (zeus_align_up_size(next_cap, 8u, &cap_aligned)) {
        next_cap = cap_aligned;
    }
#endif

    ZeusArenaSlab *slab = arena_new_slab(next_cap, eff_align);
    if (slab == NULL) {
        return NULL;
    }

    if (arena->head == NULL) {
        arena->head = slab;
    } else {
        arena->current->next = slab;
    }
    arena->current = slab;
    arena->total_allocated += slab->cap;

    uint8_t *out = slab->data + lead;
    slab->used = lead + alloc_span;
    arena->cur_ptr = slab->data + slab->used;
    arena->cur_end = slab->data + slab->cap;
    arena->total_used += slab->used;
    arena_poison_uninit(out, size, size_up8);
    return out;
}

void *zeus_arena_alloc_zero_aligned(ZeusArena *arena, size_t size, size_t align) {
    void *ptr = zeus_arena_alloc_aligned(arena, size, align);
    if (ptr != NULL && size > 0) {
        memset(ptr, 0, size);
    }
    return ptr;
}

void *zeus_arena_alloc(ZeusArena *arena, size_t size) {
    return zeus_arena_alloc_aligned(arena, size, alignof(max_align_t));
}

void *zeus_arena_alloc_zero(ZeusArena *arena, size_t size) {
    return zeus_arena_alloc_zero_aligned(arena, size, alignof(max_align_t));
}

void *zeus_arena_memdup(ZeusArena *arena, const void *src, size_t len, size_t align) {
    if (len == 0) {
        return zeus_arena_alloc_aligned(arena, 1, align);
    }
    ZEUS_ASSERT(src != NULL);
    void *dst = zeus_arena_alloc_aligned(arena, len, align);
    if (dst == NULL) {
        return NULL;
    }
    memcpy(dst, src, len);
    return dst;
}

char *zeus_arena_strndup(ZeusArena *arena, const char *src, size_t len) {
    size_t alloc_len = 0;
    if (!zeus_add_size(len, 1u, &alloc_len)) {
        return NULL;
    }
    char *dst = (char *)zeus_arena_alloc_aligned(arena, alloc_len, 1u);
    if (dst == NULL) {
        return NULL;
    }
    if (len > 0) {
        ZEUS_ASSERT(src != NULL);
        memcpy(dst, src, len);
    }
    dst[len] = '\0';
    return dst;
}

char *zeus_arena_strdup(ZeusArena *arena, const char *src) {
    ZEUS_ASSERT(src != NULL);
    return zeus_arena_strndup(arena, src, strlen(src));
}
