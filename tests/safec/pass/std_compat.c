#include <stdio.h>
#include <stdlib.h>

#include "std_headers/vec.h"
#include "std_headers/text.h"
#include "std_headers/map.h"
#include "std_headers/arena.h"
#include "std_headers/pool.h"
#include "std_headers/result.h"
#include "std_headers/mutex.h"
#include "std_headers/thread.h"

struct SharedCounter {
    ScMutex mu;
    int total _Guarded_by(mu);
};

static int compute_job(WorkItem *_Owned item) {
    int r = item->a * 10 + item->b;
    if (item->out_box) {
        r += *item->out_box;
        free(_Take(item->out_box));
    }
    free(item);
    return r;
}

static IntResult safe_div(int a, int b) {
    if (b == 0) { return res_err(-1); }
    return res_ok(a / b);
}

int main(void) {
    /* 1. vec.h */
    IntVec v = {0};
    for (int i = 1; i <= 10; i++) {
        if (intvec_push(&v, i) != 0) { intvec_free(&v); return 1; }
    }
    int vsum = 0;
    if (v.data) {
        for (size_t i = 0u; i < v.len; i++) {
            vsum += v.data[i];
        }
    }
    intvec_free(&v);

    /* 2. text.h */
    StrView sv = strview_from_cstr("hello");
    Text txt = {0};
    (void)text_append_char(&txt, 'S');
    (void)text_append_char(&txt, 'C');
    int tlen = (int)sv.len + (int)txt.len;
    text_free(&txt);

    /* 3. map.h */
    IntMap m = {0};
    if (intmap_init(&m, 16u) != 0) { intmap_free(&m); return 2; }
    (void)intmap_put(&m, 7, 70);
    (void)intmap_put(&m, 23, 230);
    int mv1 = 0;
    int mv2 = 0;
    (void)intmap_get(&m, 7, &mv1);
    (void)intmap_get(&m, 23, &mv2);
    intmap_free(&m);

    /* 4. arena.h + pool.h */
    Arena a = {0};
    if (arena_init(&a, 1024u) != 0) { arena_free(&a); return 3; }
    PoolNode *_Nullable n1 = pool_alloc_node(&a);
    PoolNode *_Nullable n2 = pool_alloc_node(&a);
    int psum = 0;
    if (n1 && n2) {
        n1->value = 11;
        n2->value = 31;
        n1->next = n2;
        psum = n1->value + n2->value;
    }
    arena_reset(&a);
    arena_free(&a);

    /* 5. result.h */
    IntResult r1 = safe_div(84, 2);
    IntResult r2 = safe_div(84, 0);
    int ru1 = res_unwrap_or(&r1, -1);
    int ru2 = res_unwrap_or(&r2, 8);
    int rsum = ru1 + ru2;

    /* 6. mutex.h */
    struct SharedCounter sc = {0};
    sc_mutex_lock(&sc.mu);
    sc.total += 100;
    int mval = sc.total;
    sc_mutex_unlock(&sc.mu);

    /* 7. thread.h (_Send) */
    WorkItem *_Owned _Nullable job = malloc(sizeof(WorkItem));
    int jres = 0;
    if (job) {
        job->a = 3;
        job->b = 4;
        job->out_box = malloc(sizeof(int));
        if (job->out_box) { *job->out_box = 5; }
        jres = sc_run_send_task(compute_job, job);
    }

    printf("%d %d %d %d %d %d %d\n", vsum, tlen, mv1 + mv2, psum, rsum, mval, jres);
    return (vsum == 55 && tlen == 7 && (mv1 + mv2) == 300 && psum == 42 &&
            rsum == 50 && mval == 100 && jres == 39) ? 0 : 4;
}
