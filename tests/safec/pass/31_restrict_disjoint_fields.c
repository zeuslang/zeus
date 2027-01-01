/* Safe C [SC0224] restrict aliasing positive tests:
 * Distinct struct fields, nested struct fields, dynamically indexed struct
 * array elements (e.g. pthread_cond_wait(&lane->cv, &lane->lock)), same union
 * arm subfields, pointer-member deref levels, and local restrict on distinct
 * fields must NEVER trigger false-positive [SC0224] errors.
 */
#include <safec.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct InnerPair {
    int x;
    int y;
} InnerPair;

typedef struct SyncLane {
    int cv;
    int lock;
    InnerPair inner;
} SyncLane;

typedef struct Waiter {
    int header;
    SyncLane lanes[4];
} Waiter;

typedef struct TaggedUnionStruct {
    int tag;
    union {
        InnerPair s1;
        int raw[2];
    } u;
    int tail;
} TaggedUnionStruct;

typedef struct _View Node {
    int a;
    int b;
    int arr_a[4];
    int arr_b[4];
    struct Node *_Nullable child;
    struct Node *_Nullable other;
} Node;

static _Thread_local Waiter g_waiter;

static void pair_wait(int *restrict cv, int *restrict lock) {
    *cv += 1;
    *lock += 2;
}

static void swap_lanes(SyncLane *restrict a, SyncLane *restrict b) {
    int tmp = a->cv;
    a->cv = b->cv;
    b->cv = tmp;
}

static void touch_nodes(Node *restrict a, Node *restrict b) {
    a->a += 1;
    b->b += 2;
}

static int test_dynamic_lane_fields(Waiter *w, size_t lane_idx) {
    if (lane_idx >= 4u) { lane_idx = 0u; }
    SyncLane *lane = &w->lanes[lane_idx];
    /* Dynamically indexed struct pointer: distinct fields (&lane->cv vs &lane->lock) */
    pair_wait(&lane->cv, &lane->lock);
    /* Nested struct fields through dynamically indexed pointer */
    pair_wait(&lane->inner.x, &lane->inner.y);
    /* Direct dynamically indexed element fields */
    pair_wait(&w->lanes[lane_idx].cv, &w->lanes[lane_idx].lock);
    /* Local restrict on one field while mutating a distinct field */
    {
        int *restrict r_cv = &lane->cv;
        lane->lock += 1;
        *r_cv += 1;
    }
    return lane->cv + lane->lock + lane->inner.x + lane->inner.y;
}

static int test_struct_and_nested_fields(Node *p, size_t idx) {
    if (idx >= 4u) { idx = 0u; }
    /* Distinct fields via pointer */
    pair_wait(&p->a, &p->b);
    /* Distinct array fields via memcpy and dynamic index */
    memcpy(p->arr_a, p->arr_b, sizeof(p->arr_a));
    pair_wait(&p->arr_a[idx], &p->arr_b[idx]);
    /* Local restrict on one field while mutating distinct field */
    {
        int *restrict ra = &p->a;
        p->b += 1;
        *ra += 1;
    }
    /* Distinct indirection depths: p vs p->child, p->child vs p->other */
    if (p->child != NULL) {
        pair_wait(&p->child->a, &p->child->b);
        if (p->other != NULL) {
            touch_nodes(p->child, p->other);
        }
    }
    if (p->child != NULL) {
        touch_nodes(p, p->child);
    }
    /* Direct struct value fields (local & global) */
    SyncLane local_lane = { 1, 2, { 3, 4 } };
    pair_wait(&local_lane.cv, &local_lane.lock);
    pair_wait(&local_lane.inner.x, &local_lane.inner.y);
    {
        int *restrict rl = &local_lane.cv;
        local_lane.lock += 1;
        *rl += 1;
    }
    pair_wait(&g_waiter.lanes[0].cv, &g_waiter.lanes[0].lock);
    return p->a + p->b + local_lane.cv + local_lane.lock;
}

static int test_union_disjoint_cases(TaggedUnionStruct *tu) {
    /* Struct field outside union vs union arm field */
    pair_wait(&tu->tag, &tu->u.s1.x);
    pair_wait(&tu->u.s1.x, &tu->tail);
    /* Distinct struct fields inside the SAME union arm */
    pair_wait(&tu->u.s1.x, &tu->u.s1.y);
    return tu->tag + tu->u.s1.x + tu->u.s1.y + tu->tail;
}

static int test_index_increment_invalidation(Waiter *w) {
    size_t i = 0u;
    SyncLane *l0 = &w->lanes[i];
    i++;
    SyncLane *l1 = &w->lanes[i];
    swap_lanes(l0, l1);
    return l0->cv + l1->cv;
}

int main(void) {
    Waiter w;
    memset(&w, 0, sizeof(w));
    int r1 = test_dynamic_lane_fields(&w, 2u);

    Node child = { 1, 2, { 0 }, { 0 }, NULL, NULL };
    Node other = { 3, 4, { 0 }, { 0 }, NULL, NULL };
    Node root = { 5, 6, { 1, 2, 3, 4 }, { 5, 6, 7, 8 }, &child, &other };
    int r2 = test_struct_and_nested_fields(&root, 1u);

    TaggedUnionStruct tu;
    memset(&tu, 0, sizeof(tu));
    int r3 = test_union_disjoint_cases(&tu);

    int r4 = test_index_increment_invalidation(&w);
    printf("ok=%d,%d,%d,%d\n", r1, r2, r3, r4);
    return 0;
}
