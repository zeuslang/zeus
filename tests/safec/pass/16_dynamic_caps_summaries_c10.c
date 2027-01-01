/* C10.2: Safe C dynamic caps (>1024 locals, >1024 _Owned fields) & intra-TU callee summaries */
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>

/* --- 1. >1024 _Owned struct fields (bit index 1100!) --- */
struct BigOwned {
    int *_Owned _Nullable slots[1100];
    int *_Owned _Nullable tail;
};

static int test_big_owned_struct(void) {
    struct BigOwned b = { { NULL }, NULL };
    int *_Owned _Nullable p = (int *_Owned _Nullable)malloc(sizeof(int));
    if (p == NULL) { return 1; }
    *p = 77;
    b.tail = _Take(p);

    int val = 0;
    if (b.tail != NULL) { val = *b.tail; }

    int *_Owned _Nullable old = _Take(b.tail);
    if (old != NULL) { free(old); }
    return val;
}

/* --- 2. >1024 local variables in one function (including _Owned & borrow past id 1024) --- */
#define DECL_10(base) \
    int v_##base##_0 = 1; int v_##base##_1 = 1; int v_##base##_2 = 1; int v_##base##_3 = 1; int v_##base##_4 = 1; \
    int v_##base##_5 = 1; int v_##base##_6 = 1; int v_##base##_7 = 1; int v_##base##_8 = 1; int v_##base##_9 = 1; \
    acc += v_##base##_0 + v_##base##_1 + v_##base##_2 + v_##base##_3 + v_##base##_4 + \
           v_##base##_5 + v_##base##_6 + v_##base##_7 + v_##base##_8 + v_##base##_9;
#define DECL_100(base) \
    DECL_10(base##_0) DECL_10(base##_1) DECL_10(base##_2) DECL_10(base##_3) DECL_10(base##_4) \
    DECL_10(base##_5) DECL_10(base##_6) DECL_10(base##_7) DECL_10(base##_8) DECL_10(base##_9)

static int test_many_locals(void) {
    int acc = 0;
    DECL_100(a) DECL_100(b) DECL_100(c) DECL_100(d) DECL_100(e)
    DECL_100(f) DECL_100(g) DECL_100(h) DECL_100(i) DECL_100(j)
    DECL_100(k) /* 1100 scalar locals */

    int *_Owned _Nullable late_own = (int *_Owned _Nullable)malloc(sizeof(int));
    if (late_own == NULL) { return 0; }
    *late_own = 23;
    const int *late_borrow = late_own;
    acc += *late_borrow;
    free(late_own);
    return acc;
}

/* --- 3. Intra-TU reads_only summary preserves nullability, DBM bounds & tagged unions --- */
typedef struct _View Box {
    int * _Nullable ptr;
    int tag_val;
} Box;

static int inspect_box_ro(Box *b) {
    /* Non-const param, but reads_only intra-TU summary proves zero writes! */
    return b->tag_val + (b->ptr != NULL ? 1 : 0);
}

static int test_summary_nullability(Box *b) {
    if (b->ptr != NULL) {
        int extra = inspect_box_ro(b);
        return *b->ptr + extra;
    }
    return 0;
}

typedef struct _View SliceBuf {
    int *__counted_by(n) data;
    int n;
} SliceBuf;

static int peek_len_ro(SliceBuf *s) {
    return s->n;
}

__bounds_proven
static int test_summary_bounds(SliceBuf *s, int idx) {
    if (idx >= 0 && idx < s->n) {
        int len = peek_len_ro(s);
        return s->data[idx] + len;
    }
    return 0;
}

enum Kind { K_INT = 1, K_DBL = 2 };
typedef struct TaggedVal {
    enum Kind k;
    union _Tagged_union(k) {
        int iv _When(K_INT);
        double dv _When(K_DBL);
    } u;
} TaggedVal;

static int peek_kind_ro(TaggedVal *tv) {
    return (int)tv->k;
}

static int test_summary_tags(TaggedVal *tv) {
    tv->k = K_INT;
    tv->u.iv = 55;
    int k = peek_kind_ro(tv);
    return tv->u.iv + k;
}

/* --- 4. Intra-TU no_free summary preserves live borrow across non-owning field mutation --- */
typedef struct Holder {
    int *_Owned _Nullable data;
    int count;
} Holder;

static void bump_count_nofree(Holder *h) {
    /* Mutates scalar field only — never frees or overwrites _Owned h->data! */
    h->count += 10;
}

static int test_summary_nofree_borrow(void) {
    Holder h = { NULL, 5 };
    int *_Owned _Nullable d = (int *_Owned _Nullable)malloc(sizeof(int));
    if (d == NULL) { return 0; }
    *d = 30;
    h.data = _Take(d);

    int out = 0;
    if (h.data != NULL) {
        const int *bp = h.data;
        bump_count_nofree(&h);
        out = *bp + h.count;
    }

    int *_Owned _Nullable old = _Take(h.data);
    if (old != NULL) { free(old); }
    return out;
}

int main(void) {
    int r1 = test_big_owned_struct();
    int r2 = test_many_locals();
    int x = 19;
    Box bx = { &x, 4 };
    int r3 = test_summary_nullability(&bx);
    int arr[3] = { 10, 20, 30 };
    SliceBuf sb = { arr, 3 };
    int r4 = test_summary_bounds(&sb, 2);
    TaggedVal tv;
    tv.k = K_INT;
    tv.u.iv = 0;
    int r5 = test_summary_tags(&tv);
    int r6 = test_summary_nofree_borrow();
    printf("c10_2=%d,%d,%d,%d,%d,%d\n", r1, r2, r3, r4, r5, r6);
    return 0;
}
