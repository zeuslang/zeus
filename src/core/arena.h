#ifndef ZEUS_ARENA_H
#define ZEUS_ARENA_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if defined(__SANITIZE_ADDRESS__)
#define ZEUS_ARENA_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define ZEUS_ARENA_ASAN 1
#endif
#endif
#ifndef ZEUS_ARENA_ASAN
#define ZEUS_ARENA_ASAN 0
#endif

#if defined(ZEUS_VALGRIND)
#define ZEUS_ARENA_VALGRIND 1
#else
#define ZEUS_ARENA_VALGRIND 0
#endif

#if defined(ZEUS_DEBUG) || !defined(NDEBUG) || ZEUS_ARENA_ASAN || ZEUS_ARENA_VALGRIND
#define ZEUS_ARENA_POISON 1
#else
#define ZEUS_ARENA_POISON 0
#endif

typedef struct ZeusArenaSlab ZeusArenaSlab;

typedef struct ZeusArena {
    ZeusArenaSlab *head;
    ZeusArenaSlab *current;
    uint8_t *cur_ptr;
    uint8_t *cur_end;
    size_t default_slab_size;
    size_t total_allocated;
    size_t total_used;
} ZeusArena;

/* Initialize arena; default_slab_size == 0 uses 64 KiB. */
void zeus_arena_init(ZeusArena *arena, size_t default_slab_size);

/* Release all slabs back to the OS. Arena may be re-used after init. */
void zeus_arena_free(ZeusArena *arena);

/* Reset arena in O(1) for reuse (keeps first slab, releases overflow slabs). */
void zeus_arena_reset(ZeusArena *arena);

/* Allocate uninitialized or zeroed memory with explicit power-of-2 alignment. */
void *zeus_arena_alloc_aligned(ZeusArena *arena, size_t size, size_t align);
void *zeus_arena_alloc_zero_aligned(ZeusArena *arena, size_t size, size_t align);

/* Convenience allocations using alignof(max_align_t). */
void *zeus_arena_alloc(ZeusArena *arena, size_t size);
void *zeus_arena_alloc_zero(ZeusArena *arena, size_t size);

/* Duplicate memory / strings into arena. */
void *zeus_arena_memdup(ZeusArena *arena, const void *src, size_t len, size_t align);
char *zeus_arena_strndup(ZeusArena *arena, const char *src, size_t len);
char *zeus_arena_strdup(ZeusArena *arena, const char *src);

static inline void *zeus_arena_alloc_fast(ZeusArena *arena, size_t size, size_t align) {
#if ZEUS_ARENA_POISON
    return zeus_arena_alloc_aligned(arena, size, align);
#else
    if (size > 0u && align > 0u && (align & (align - 1u)) == 0u && arena->cur_ptr != NULL) {
        uintptr_t p = (uintptr_t)arena->cur_ptr;
        uintptr_t mask = (uintptr_t)(align - 1u);
        if (p <= UINTPTR_MAX - mask) {
            uintptr_t aligned = (p + mask) & ~mask;
            uintptr_t end = (uintptr_t)arena->cur_end;
            if (aligned <= end && size <= (size_t)(end - aligned)) {
                uint8_t *out = (uint8_t *)aligned;
                arena->total_used += (size_t)((out + size) - arena->cur_ptr);
                arena->cur_ptr = out + size;
                return out;
            }
        }
    }
    return zeus_arena_alloc_aligned(arena, size, align);
#endif
}

static inline void *zeus_arena_alloc_zero_fast(ZeusArena *arena, size_t size, size_t align) {
#if ZEUS_ARENA_POISON
    return zeus_arena_alloc_zero_aligned(arena, size, align);
#else
    if (size > 0u && align > 0u && (align & (align - 1u)) == 0u && arena->cur_ptr != NULL) {
        uintptr_t p = (uintptr_t)arena->cur_ptr;
        uintptr_t mask = (uintptr_t)(align - 1u);
        if (p <= UINTPTR_MAX - mask) {
            uintptr_t aligned = (p + mask) & ~mask;
            uintptr_t end = (uintptr_t)arena->cur_end;
            if (aligned <= end && size <= (size_t)(end - aligned)) {
                uint8_t *out = (uint8_t *)aligned;
                arena->total_used += (size_t)((out + size) - arena->cur_ptr);
                arena->cur_ptr = out + size;
                memset(out, 0, size);
                return out;
            }
        }
    }
    return zeus_arena_alloc_zero_aligned(arena, size, align);
#endif
}

#define ZEUS_ARENA_NEW(arena, T) ((T *)zeus_arena_alloc_zero_fast((arena), sizeof(T), alignof(T)))
#define ZEUS_ARENA_NEW_ARRAY(arena, T, count) \
    ((T *)zeus_arena_alloc_zero_fast((arena), sizeof(T) * (count), alignof(T)))
#define ZEUS_ARENA_ALLOC_ARRAY(arena, T, count) \
    ((T *)zeus_arena_alloc_fast((arena), sizeof(T) * (count), alignof(T)))

#endif /* ZEUS_ARENA_H */
