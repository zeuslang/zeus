/* EXPECT: [SC0001] */
/* ZEUS-039 soundness: Mutating helper `ensure_cap(h)` keeps `h` valid, but MUST still
 * invalidate borrows derived from `h`'s owned fields (`elem = &h->slots[0]`)! */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

struct Heap {
    uint32_t *_Owned __counted_by_or_null(cap) _Nullable slots;
    size_t cap;
};

struct Ctx {
    struct Heap *_Owned _Nullable heap;
};

static struct Heap *__single _Nullable find_heap(struct Ctx *__single ctx) {
    return ctx->heap;
}

static void ensure_cap(struct Heap *__single h, size_t need) {
    if (h->cap >= need) { return; }
    uint32_t *_Owned _Nullable p = (uint32_t *)calloc(need, sizeof(uint32_t));
    if (p == NULL) { return; }
    if (h->slots != NULL) { free(_Take(h->slots)); }
    _Set(h->slots, h->cap, _Take(p), need);
}

uint32_t bad_uaf(struct Ctx *__single ctx) {
    struct Heap *__single _Nullable h = find_heap(ctx);
    if (h == NULL || h->slots == NULL || h->cap < 1u) { return 0u; }
    uint32_t *__single elem = &h->slots[0];
    ensure_cap(h, 64u); /* reallocates h->slots -> MUST kill `elem`! */
    return *elem;
}
