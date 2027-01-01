/* Real-world Safe C Containers & Typed Arena Pool Library:
 * - Dynamic growable vector (IntVec) with _Owned, _Take, _Set, realloc failure recovery
 * - Open-addressed hash table (IntMap) with __counted_by + __bounds_proven lookup hot loop
 * - Typed arena pool (_In_pool, _In_pool_of, _Resets_pool) with shared/cyclic graph nodes
 * - struct _View slice iterator borrowing from IntVec
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

/* ---------- 1. Growable Vector with _Owned + _Set + realloc recovery ---------- */

typedef struct IntVec {
    int32_t *_Owned _Nullable __counted_by_or_null(cap) data;
    int32_t len;
    int32_t cap;
} IntVec;

static int vec_reserve(IntVec *v, int32_t need) {
    if (need <= v->cap) { return 1; }
    int32_t ncap = v->cap > 0 ? v->cap * 2 : 8;
    while (ncap < need) { ncap *= 2; }
    int32_t *_Owned _Nullable old = _Take(v->data);
    int32_t *_Owned _Nullable grown = realloc(old, (size_t)ncap * sizeof(int32_t));
    if (!grown) {
        _Set(v->data, v->cap, _Take(old), v->cap);
        return 0;
    }
    _Set(v->data, v->cap, _Take(grown), ncap);
    return 1;
}

static int vec_push(IntVec *v, int32_t val) {
    if (!vec_reserve(v, v->len + 1)) { return 0; }
    if (!v->data || v->len < 0 || v->len >= v->cap) { return 0; }
    v->data[v->len] = val;
    v->len++;
    return 1;
}

static void vec_destroy(IntVec *_Empties v) {
    int32_t *_Owned _Nullable d = _Take(v->data);
    if (d) { free(_Take(d)); }
    _Set(v->data, v->cap, NULL, 0);
    v->len = 0;
}

/* ---------- 2. struct _View Slice + __bounds_proven Reduction ---------- */

struct _View IntSlice {
    const int32_t *__counted_by(len) ptr;
    int32_t len;
};

__bounds_proven
__attribute__((noinline)) static int64_t sum_slice_proven(const int32_t *__counted_by(n) xs, int32_t n) {
    int64_t acc = 0;
    for (int32_t i = 0; i < n; i++) {
        acc += (int64_t)xs[i] * (int64_t)(i + 1);
    }
    return acc;
}

static int64_t sum_view(struct IntSlice sl) {
    if (sl.len < 0) { return 0; }
    return sum_slice_proven(sl.ptr, sl.len);
}

/* ---------- 3. Open-Addressed Hash Table with __bounds_proven Probe Loop ---------- */

typedef struct MapSlot {
    int32_t key;
    int32_t val;
    int32_t state; /* 0 = empty, 1 = occupied */
} MapSlot;

typedef struct IntMap {
    MapSlot *_Owned _Nullable __counted_by_or_null(cap) slots;
    int32_t cap;
    int32_t count;
} IntMap;

static uint32_t hash_i32(int32_t k) {
    uint32_t x = (uint32_t)k;
    x ^= x >> 16;
    x *= 0x7feb352du;
    x ^= x >> 15;
    x *= 0x846ca68bu;
    x ^= x >> 16;
    return x;
}

/* __bounds_proven hot loop: zero runtime bounds checks on hash-table lookup! */
__bounds_proven
__attribute__((noinline)) static int32_t map_find_proven(const MapSlot *__counted_by(cap) slots, int32_t cap,
                               int32_t key, int32_t *out_val)
    _Pre(cap > 0)
{
    int32_t start = (int32_t)(hash_i32(key) % (uint32_t)cap);
    if (start < 0 || start >= cap) { return 0; }
    for (int32_t step = 0; step < cap; step++) {
        int32_t idx = start + step;
        if (idx >= cap) { idx -= cap; }
        if (idx < 0 || idx >= cap) { return 0; }
        if (slots[idx].state == 0) {
            return 0;
        }
        if (slots[idx].key == key) {
            *out_val = slots[idx].val;
            return 1;
        }
    }
    return 0;
}

static int map_init(IntMap *m, int32_t cap) {
    MapSlot *_Owned _Nullable old = _Take(m->slots);
    if (old) { free(_Take(old)); }
    MapSlot *_Owned _Nullable s = calloc((size_t)cap, sizeof(MapSlot));
    if (!s) {
        _Set(m->slots, m->cap, NULL, 0);
        m->count = 0;
        return 0;
    }
    _Set(m->slots, m->cap, _Take(s), cap);
    m->count = 0;
    return 1;
}

static int map_put_slots(MapSlot *__counted_by(cap) slots, int32_t cap,
                         int32_t key, int32_t val, int32_t *count_io) {
    if (cap <= 0) { return 0; }
    int32_t start = (int32_t)(hash_i32(key) % (uint32_t)cap);
    if (start < 0 || start >= cap) { return 0; }
    for (int32_t step = 0; step < cap; step++) {
        int32_t idx = start + step;
        if (idx >= cap) { idx -= cap; }
        if (idx < 0 || idx >= cap) { return 0; }
        if (slots[idx].state == 0 || slots[idx].key == key) {
            if (slots[idx].state == 0) { (*count_io)++; }
            slots[idx].key = key;
            slots[idx].val = val;
            slots[idx].state = 1;
            return 1;
        }
    }
    return 0;
}

static int map_put(IntMap *m, int32_t key, int32_t val) {
    if (!m->slots || m->cap <= 0) { return 0; }
    return map_put_slots(m->slots, m->cap, key, val, &m->count);
}

static void map_destroy(IntMap *_Empties m) {
    MapSlot *_Owned _Nullable s = _Take(m->slots);
    if (s) { free(_Take(s)); }
    _Set(m->slots, m->cap, NULL, 0);
    m->count = 0;
}

/* ---------- 4. Typed Arena Pool (_In_pool / _In_pool_of / _Resets_pool) ---------- */

typedef struct GraphNode {
    int32_t id;
    int32_t weight;
    struct GraphNode *_In_pool _Nullable left;
    struct GraphNode *_In_pool _Nullable right;
} GraphNode;

typedef struct NodePool {
    _Alignas(GraphNode) unsigned char storage[32u * sizeof(GraphNode)];
    int32_t used;
} NodePool;

__attribute__((malloc)) __unsafe static GraphNode *_In_pool _Nullable pool_alloc_node(NodePool *pool, int32_t id, int32_t w) {
    if (pool->used < 0 || pool->used >= 32) { return NULL; }
    int32_t idx = pool->used++;
    if (idx < 0 || idx >= 32) { return NULL; }
    GraphNode *n = (GraphNode *)(pool->storage + (size_t)idx * sizeof(GraphNode));
    n->id = id;
    n->weight = w;
    n->left = NULL;
    n->right = NULL;
    return n;
}

static void pool_link(NodePool *pool, GraphNode *_In_pool_of(pool) a,
                      GraphNode *_In_pool_of(pool) b) {
    (void)pool;
    a->left = b;
    b->right = a; /* cyclic pointer allowed safely inside the same typed pool! */
}

static void pool_reset(NodePool *_Resets_pool pool) {
    pool->used = 0;
}

int main(void) {
    /* Exercise IntVec + struct _View + __bounds_proven reduction */
    IntVec v = {0};
    for (int32_t i = 1; i <= 24; i++) {
        if (!vec_push(&v, i * 3 - 5)) {
            vec_destroy(&v);
            return 1;
        }
    }
    int64_t vsum = 0;
    if (v.data && v.len >= 0 && v.len <= v.cap) {
        struct IntSlice sl = { .ptr = v.data, .len = v.len };
        vsum = sum_view(sl);
    }
    vec_destroy(&v);

    /* Exercise IntMap + __bounds_proven probe loop */
    IntMap m = {0};
    if (!map_init(&m, 64)) { map_destroy(&m); return 1; }
    for (int32_t k = 1; k <= 30; k++) {
        if (!map_put(&m, k * 17, k * k + 7)) {
            map_destroy(&m);
            return 1;
        }
    }
    int64_t msum = 0;
    for (int32_t k = 1; k <= 35; k++) {
        int32_t mcap = m.cap;
        if (m.slots && mcap > 0) {
            int32_t found_v = 0;
            if (map_find_proven(m.slots, mcap, k * 17, &found_v)) {
                msum += found_v;
            }
        }
    }
    map_destroy(&m);

    /* Exercise typed arena pool with cyclic graph nodes + reset */
    NodePool pool = {0};
    GraphNode *_Nullable n0 = pool_alloc_node(&pool, 1, 100);
    GraphNode *_Nullable n1 = pool_alloc_node(&pool, 2, 250);
    int32_t psum = 0;
    if (n0 && n1) {
        pool_link(&pool, n0, n1);
        const GraphNode *_Nullable back = n0->left;
        if (back) {
            const GraphNode *_Nullable cycle = back->right;
            if (cycle) {
                psum = n0->weight + back->weight + cycle->id;
            }
        }
    }
    pool_reset(&pool);

    printf("containers_arena: vsum=%lld msum=%lld psum=%d\n",
           (long long)vsum, (long long)msum, psum);
    return (vsum == 13200 && msum == 9665 && psum == 351) ? 0 : 1;
}
