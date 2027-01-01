#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ZEUS-038: Disjoint calls (mix(&h, ...), memset(&local, ...)) and local struct copies
 * preserve field-path nullability narrowing (`t->items != NULL`) across loops. */
struct PodSub {
    uint32_t a;
    uint32_t b;
};

struct LocalDesc {
    struct PodSub uav;
    uint32_t tag;
};

struct Table38 {
    uint32_t *_Owned __counted_by_or_null(len) _Nullable items;
    size_t len;
};

static void mix38(uint64_t *__single h, uint32_t v) {
    *h = (*h * 31u) ^ (uint64_t)v;
}

static uint64_t hash_table38(const struct Table38 *__single t) {
    uint64_t h = 0u;
    struct LocalDesc zero_s;
    struct LocalDesc cur_s = { { 1u, 2u }, 3u };
    struct LocalDesc snap = { { 4u, 5u }, 6u };
    if (t->items != NULL) {
        memset(&zero_s, 0, sizeof(zero_s));
        cur_s.uav = snap.uav;
        for (size_t i = 0u; i < t->len; i++) {
            mix38(&h, t->items[i]);
        }
        h ^= (uint64_t)(zero_s.tag + cur_s.uav.a);
    }
    return h;
}

/* ZEUS-039: Passing a borrowed struct pointer `h` to a non-consuming mutating helper
 * `ensure_cap39(h, idx)` does NOT invalidate `h` itself (`[SC0001]`). */
struct Heap39 {
    uint32_t *_Owned __counted_by_or_null(cap) _Nullable slots;
    size_t cap;
};

struct Ctx39 {
    struct Heap39 *_Owned _Nullable heap;
};

static struct Heap39 *__single _Nullable find_heap39(struct Ctx39 *__single ctx) {
    return ctx->heap;
}

static int ensure_cap39(struct Heap39 *__single h, size_t need) {
    if (h->cap >= need) { return 0; }
    uint32_t *_Owned _Nullable p = (uint32_t *)calloc(need, sizeof(uint32_t));
    if (p == NULL) { return -1; }
    if (h->slots != NULL) { free(_Take(h->slots)); }
    _Set(h->slots, h->cap, _Take(p), need);
    return 0;
}

static uint32_t run_zeus039(void) {
    struct Ctx39 ctx = { NULL };
    struct Heap39 *_Owned _Nullable hp = (struct Heap39 *)calloc(1u, sizeof(struct Heap39));
    if (hp == NULL) { return 0u; }
    ctx.heap = _Take(hp);

    struct Heap39 *__single _Nullable h = find_heap39(&ctx);
    uint32_t res = 0u;
    if (h != NULL && ensure_cap39(h, 4u) == 0 && h->slots != NULL && h->cap >= 4u) {
        h->slots[2] = 77u;
        res = h->slots[2];
    }
    struct Heap39 *_Owned _Nullable done = _Take(ctx.heap);
    if (done != NULL) {
        if (done->slots != NULL) { free(_Take(done->slots)); }
        free(done);
    }
    return res;
}

/* ZEUS-040: Direct move of non-_Nullable _Owned parameter into struct field without _Take(). */
struct Node40 {
    int val;
    struct Node40 *_Owned _Nullable next;
};

struct List40 {
    struct Node40 *_Owned _Nullable head;
};

static void list40_push(struct List40 *__single l, struct Node40 *_Owned node) {
    if (node->next != NULL) { free(_Take(node->next)); }
    node->next = _Take(l->head);
    l->head = node;
}

static int run_zeus040(void) {
    struct List40 l = { NULL };
    struct Node40 *_Owned _Nullable n = (struct Node40 *)calloc(1u, sizeof(struct Node40));
    if (n == NULL) { return 0; }
    n->val = 55;
    list40_push(&l, _Take(n));
    int out = 0;
    struct Node40 *_Owned _Nullable pop = _Take(l.head);
    if (pop != NULL) {
        out = pop->val;
        if (pop->next != NULL) { free(_Take(pop->next)); }
        free(pop);
    }
    return out;
}

/* ZEUS-041: Hot loop passing stack/invariant slice at -O2 -fsafe-c (no self-compare `cmp xN, xN`). */
__attribute__((noinline))
static uint32_t consume_pcm41(const int16_t *__counted_by(n) pcm, size_t n) {
    uint32_t acc = 0u;
    for (size_t i = 0u; i < n; i++) {
        acc += (uint32_t)(uint16_t)pcm[i];
    }
    return acc;
}

__attribute__((noinline))
static uint32_t push_pcm_loop41(const uint32_t *__counted_by(chunks) in_vals, size_t chunks) {
    int16_t tmp_pcm[8];
    uint32_t total = 0u;
    for (size_t c = 0u; c < chunks; c++) {
        for (size_t k = 0u; k < 8u; k++) {
            tmp_pcm[k] = (int16_t)(in_vals[c] + (uint32_t)k);
        }
        total += consume_pcm41(tmp_pcm, 8u);
    }
    return total;
}

int main(void) {
    struct Table38 t = { NULL, 0u };
    uint32_t *_Owned _Nullable arr = (uint32_t *)calloc(4u, sizeof(uint32_t));
    if (arr == NULL) { return 1; }
    arr[0] = 1u; arr[1] = 2u; arr[2] = 3u; arr[3] = 4u;
    _Set(t.items, t.len, _Take(arr), 4u);
    uint64_t r38 = hash_table38(&t);
    free(_Take(t.items));

    uint32_t r39 = run_zeus039();
    int r40 = run_zeus040();

    uint32_t chunks[3] = { 10u, 20u, 30u };
    uint32_t r41 = push_pcm_loop41(chunks, 3u);

    printf("z38_41:%llu,%u,%d,%u\n", (unsigned long long)r38, r39, r40, r41);
    return (r39 == 77u && r40 == 55 && r41 == 564u) ? 0 : 1;
}
