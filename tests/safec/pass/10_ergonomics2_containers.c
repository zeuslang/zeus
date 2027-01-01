#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

/* 1. Field-disjoint borrows & NLL dead borrow ending at last use (ZEUS-028, ZEUS-031) */
typedef struct SubA {
    int *_Owned _Nullable p;
    int tag;
} SubA;

typedef struct SubB {
    int *_Owned _Nullable q;
    int val;
} SubB;

typedef struct Pair {
    SubA a;
    SubB b;
} Pair;

static void mutate_b(SubB *b, const SubA *a) {
    if (b->q != NULL) {
        *b->q += a->tag + 10;
    }
    b->val += a->tag;
}

static int test_disjoint_and_nll(void) {
    Pair pr = {{NULL, 7}, {NULL, 3}};
    int *_Owned _Nullable pa = (int *)malloc(sizeof(int));
    int *_Owned _Nullable pb = (int *)malloc(sizeof(int));
    if (pa == NULL || pb == NULL) {
        free(_Take(pa));
        free(_Take(pb));
        return -1;
    }
    *pa = 40;
    *pb = 5;
    pr.a.p = _Take(pa);
    pr.b.q = _Take(pb);

    const int *_Nullable borrow_a = pr.a.p;
    mutate_b(&pr.b, &pr.a);
    int res = pr.b.val;
    if (borrow_a != NULL) { res += *borrow_a; }
    const int *_Nullable borrow_b = pr.b.q;
    if (borrow_b != NULL) { res += *borrow_b; }

    /* NLL: dead local borrow ends at last use before owner is freed in same scope */
    int *_Owned _Nullable single = (int *)malloc(sizeof(int));
    if (single != NULL) {
        *single = 9;
        const int *tmp_ref = single;
        res += *tmp_ref;
        free(_Take(single));
    }

    free(_Take(pr.a.p));
    free(_Take(pr.b.q));
    return res;
}

/* 2. Move-on-return for structs containing _Owned fields (ZEUS-030) */
typedef struct OwnedBox {
    int *_Owned _Nullable ptr;
    int id;
} OwnedBox;

static OwnedBox make_box_local(int id, int v) {
    OwnedBox b = {NULL, id};
    b.ptr = (int *)malloc(sizeof(int));
    if (b.ptr != NULL) {
        *b.ptr = v;
    }
    return b;
}

static OwnedBox make_box_lit(int id, int v) {
    int *_Owned _Nullable p = (int *)malloc(sizeof(int));
    if (p != NULL) {
        *p = v;
    }
    return (OwnedBox){_Take(p), id};
}

static OwnedBox forward_box(int id, int v) {
    return make_box_local(id, v);
}

static int test_move_return(void) {
    OwnedBox a = make_box_local(1, 100);
    OwnedBox b = make_box_lit(2, 200);
    OwnedBox c = forward_box(3, 300);
    int sum = a.id + b.id + c.id;
    if (a.ptr != NULL) { sum += *a.ptr; }
    if (b.ptr != NULL) { sum += *b.ptr; }
    if (c.ptr != NULL) { sum += *c.ptr; }
    free(_Take(a.ptr));
    free(_Take(b.ptr));
    free(_Take(c.ptr));
    return sum;
}

/* 3. Multi-word _Owned bitsets (>64 slots) + canonical _Empties for-loop unfolding (ZEUS-016) */
typedef struct Slot80 {
    int *_Owned _Nullable p;
    int k;
} Slot80;

typedef struct Table80 {
    Slot80 slots[80];
    size_t count;
} Table80;

static void slot80_empty(Slot80 *_Empties sl) {
    free(_Take(sl->p));
    sl->k = 0;
}

static void table80_empty_direct(Table80 *_Empties t) {
    for (size_t i = 0u; i < 80u; i++) {
        if (t->slots[i].p != NULL) {
            free(_Take(t->slots[i].p));
        }
    }
    t->count = 0u;
}

static void table80_empty_helper(Table80 *_Empties t) {
    for (size_t i = 0u; i < 80u; i++) {
        slot80_empty(&t->slots[i]);
    }
    t->count = 0u;
}

/* 4. Safe dynamic slot overwrite: null-guarded + swap-via-_Take (ZEUS-027) */
static void table80_replace_guarded(Table80 *t, size_t idx, int val) {
    if (idx >= 80u) { return; }
    int *_Owned _Nullable np = (int *)malloc(sizeof(int));
    if (np == NULL) { return; }
    *np = val;
    if (t->slots[idx].p != NULL) {
        free(_Take(t->slots[idx].p));
    }
    t->slots[idx].p = _Take(np);
    t->slots[idx].k = val;
}

static int table80_swap_take(Table80 *t, size_t idx, int val) {
    if (idx >= 80u) { return 0; }
    int *_Owned _Nullable np = (int *)malloc(sizeof(int));
    if (np == NULL) { return 0; }
    *np = val;
    int *_Owned _Nullable old = _Take(t->slots[idx].p);
    t->slots[idx].p = _Take(np);
    int prev = (old != NULL) ? *old : 0;
    free(old);
    return prev;
}

static int test_table80_and_dyn_slots(void) {
    Table80 t = {{{NULL, 0}}, 0u};
    table80_replace_guarded(&t, 0u, 11);
    table80_replace_guarded(&t, 79u, 22);
    table80_replace_guarded(&t, 0u, 33);
    int prev = table80_swap_take(&t, 79u, 44);
    int sum = prev;
    const int *_Nullable p0 = t.slots[0].p;
    const int *_Nullable p79 = t.slots[79].p;
    if (p0 != NULL) { sum += *p0; }
    if (p79 != NULL) { sum += *p79; }
    table80_empty_direct(&t);

    Table80 t2 = {{{NULL, 0}}, 0u};
    table80_replace_guarded(&t2, 70u, 55);
    const int *_Nullable p70 = t2.slots[70].p;
    if (p70 != NULL) { sum += *p70; }
    table80_empty_helper(&t2);
    return sum;
}

/* 5. [static N] array parameter treated as __counted_by(N) (ZEUS-028, ZEUS-033) */
static int dot4_static(const int a[static 4], const int b[static 4]) __bounds_proven {
    int s = 0;
    for (int i = 0; i < 4; i++) {
        s += a[i] * b[i];
    }
    return s;
}

int main(void) {
    int a[4] = {1, 2, 3, 4};
    int b[4] = {5, 6, 7, 8};
    int r1 = test_disjoint_and_nll();
    int r2 = test_move_return();
    int r3 = test_table80_and_dyn_slots();
    int r4 = dot4_static(a, b);
    printf("disjoint_nll=%d move_ret=%d table80=%d static4=%d\n",
           r1, r2, r3, r4);
    return 0;
}
