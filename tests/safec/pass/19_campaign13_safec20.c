/* Safe C 2.0 pass and runtime test:
 *   - Generalized linear resource handles _Owned_handle(dtor, sentinel) with goto cleanup
 *   - Explicit goto cleanup verified by _Owned / _Owned_handle + _Take
 *   - Static lockset & _Lock_rank(N) ascending lock hierarchy with explicit unlock
 *   - _Inits_on_zero conditional definite initialization
 *   - Path-sensitive disjoint _Owned linked-list field borrows (in-place cursor delete/append)
 *   - Exhaustive switch over enum _Tagged_union
 */
#include <safec.h>
#include <stdint.h>
#include <stdlib.h>

/* ---------- P0-2: Generalized Linear Handles ---------- */
static _Atomic int g_closed_sum = 0;
static _Atomic int g_released_sum = 0;

static void mock_close(int fd) {
    g_closed_sum += fd;
}

static void mock_release(uintptr_t obj) {
    g_released_sum += (int)obj;
}

typedef _Owned_handle(mock_close, -1) int OwnedFd;
typedef _Owned_handle(mock_release, 0) uintptr_t MtlOwnedObj;

static OwnedFd mock_open(int want) {
    if (want < 0) { return -1; }
    return want;
}

static int mock_read_fd(int fd) {
    return fd * 2;
}

static int test_linear_handles(int want) {
    OwnedFd fd = mock_open(want);
    if (fd < 0) {
        return -1; /* Sentinel narrowed: no leak on error return! */
    }
    MtlOwnedObj buf = (uintptr_t)10;
    int res = mock_read_fd(fd);
    if (want == 7) {
        res += 1;
        goto cleanup;
    }
cleanup:
    if (buf != 0) { mock_release(_Take(buf)); }
    if (fd >= 0) { mock_close(_Take(fd)); }
    return res;
}

/* ---------- Explicit goto cleanup verified by _Owned + _Take ---------- */
static int test_goto_cleanup(void) {
    int trace = 0;
    int res = -1;
    int *_Owned _Nullable p = malloc(sizeof(int));
    if (p == NULL) { return -2; }
    *p = 77;

    int loop_cleanups = 0;
    for (int i = 0; i < 5; i++) {
        loop_cleanups++;
        if (i == 1) { continue; }
        if (i == 3) { break; }
    }
    /* Iterations 0, 1 (continue), 2, 3 (break) => 4 iterations */
    if (loop_cleanups != 4) {
        res = -3;
        goto cleanup;
    }

    trace = 321;
    res = *p;
cleanup:
    if (p != NULL) { free(_Take(p)); }
    if (res == 77 && trace != 321) { return -1; }
    return res;
}

/* ---------- Static lockset + _Lock_rank(N) + explicit unlock ---------- */
struct _Capability("mutex") SpinLock { int dummy; };
__unsafe static void spin_lock(struct SpinLock *__single m) _Acquires_lock(m) {
    m->dummy = 1;
}
__unsafe static void spin_unlock(struct SpinLock *__single m) _Releases_lock(m) {
    m->dummy = 0;
}

typedef struct RankedPair {
    struct SpinLock outer _Lock_rank(10);
    struct SpinLock inner _Lock_rank(20);
    int a _Guarded_by(outer);
    int b _Guarded_by(inner);
} RankedPair;

static int read_inner_locked(const RankedPair *__single rp) _Requires_lock(rp->inner) {
    return rp->b;
}

static int test_ranked_locks(RankedPair *__single rp, int early) {
    int res = 0;
    spin_lock(&rp->outer);
    rp->a += 5;
    if (early) {
        res = rp->a;
        goto unlock_outer;
    }
    spin_lock(&rp->inner); /* Rank 20 > Rank 10: valid ascending order! */
    rp->b += 11;
    res = rp->a + read_inner_locked(rp);
    spin_unlock(&rp->inner);
unlock_outer:
    spin_unlock(&rp->outer);
    return res;
}

/* ---------- P0-3: _Inits_on_zero ---------- */
typedef struct RingBuf {
    int *_Owned _Nullable data;
    int cap;
} RingBuf;

static int ring_init(RingBuf *__single _Inits_on_zero r, int fail) {
    r->cap = 0;
    int *_Owned _Nullable mem = malloc(sizeof(int));
    if (mem == NULL) { return -1; }
    *mem = 42;
    if (fail) {
        free(_Take(mem));
        return -1; /* All _Owned fields empty on non-zero return! */
    }
    r->data = _Take(mem);
    r->cap = 1;
    return 0;
}

static void ring_destroy(RingBuf *__single _Empties r) {
    if (r->data != NULL) { free(_Take(r->data)); }
    r->cap = 0;
}

static int test_inits_on_zero(void) {
    RingBuf r1 = { NULL, 0 };
    int rc1 = ring_init(&r1, 1);
    if (rc1 != 0) {
        /* Failed init: skipping ring_destroy(&r1) MUST NOT warn/error [SC0004]! */
    } else {
        ring_destroy(&r1);
    }

    RingBuf r2 = { NULL, 0 };
    int rc2 = ring_init(&r2, 0);
    if (rc2 != 0) { return -1; }
    int val = (r2.data != NULL) ? *r2.data : 0;
    ring_destroy(&r2);
    return val;
}

/* ---------- P1-2: Disjoint _Owned Linked-List Cursor Borrows ---------- */
typedef struct ListNode {
    int id;
    struct ListNode *_Owned _Nullable next;
} ListNode;

typedef struct ListCtx {
    ListNode *_Owned _Nullable head;
} ListCtx;

static int list_push_back(ListCtx *__single ctx, int id) {
    ListNode *_Owned _Nullable node = malloc(sizeof(ListNode));
    if (node == NULL) { return -1; }
    node->id = id;
    node->next = NULL;

    ListNode *_Owned _Nullable *cur = &ctx->head;
    while (*cur != NULL) {
        cur = &(*cur)->next;
    }
    *cur = _Take(node); /* *cur proved NULL at loop exit: no leak! */
    return 0;
}

static void list_remove_id(ListCtx *__single ctx, int target) {
    ListNode *_Owned _Nullable *cur = &ctx->head;
    while (*cur != NULL) {
        if ((*cur)->id == target) {
            ListNode *_Owned _Nullable victim = _Take(*cur);
            if (victim != NULL) {
                *cur = _Take(victim->next);
                free(_Take(victim));
            }
            return;
        }
        cur = &(*cur)->next;
    }
}

static int list_sum_and_clear(ListCtx *__single _Empties ctx) {
    int sum = 0;
    while (ctx->head != NULL) {
        ListNode *_Owned _Nullable n = _Take(ctx->head);
        if (n != NULL) {
            sum += n->id;
            ctx->head = _Take(n->next);
            free(_Take(n));
        }
    }
    return sum;
}

static int test_linked_list(void) {
    ListCtx ctx = { NULL };
    if (list_push_back(&ctx, 10) != 0) { (void)list_sum_and_clear(&ctx); return -1; }
    if (list_push_back(&ctx, 20) != 0) { (void)list_sum_and_clear(&ctx); return -1; }
    if (list_push_back(&ctx, 30) != 0) { (void)list_sum_and_clear(&ctx); return -1; }
    list_remove_id(&ctx, 20);
    return list_sum_and_clear(&ctx); /* 10 + 30 = 40 */
}

/* ---------- P2-2: Exhaustive switch over enum _Tagged_union ---------- */
typedef enum ValKind {
    VK_NONE = 0,
    VK_INT  = 1,
    VK_PAIR = 2
} ValKind;

typedef struct ValPair {
    int a;
    int b;
} ValPair;

typedef struct TaggedVal {
    ValKind tag;
    union _Tagged_union(tag) {
        int i _When(VK_INT);
        ValPair pair _When(VK_PAIR);
    } u;
} TaggedVal;

static int eval_tagged(const TaggedVal *__single v) {
    switch (v->tag) {
        case VK_NONE: return 0;
        case VK_INT:  return v->u.i;
        case VK_PAIR: return v->u.pair.a + v->u.pair.b;
    }
    return 0;
}

int main(void) {
    if (test_linear_handles(-1) != -1) { return 1; }
    if (test_linear_handles(7) != 15) { return 2; }
    if (g_closed_sum != 7 || g_released_sum != 10) { return 3; }

    if (test_goto_cleanup() != 77) { return 4; }

    RankedPair rp = { { 0 }, { 0 }, 0, 0 };
    {
        spin_lock(&rp.outer);
        rp.a = 1;
        spin_unlock(&rp.outer);
        spin_lock(&rp.inner);
        rp.b = 2;
        spin_unlock(&rp.inner);
    }
    if (test_ranked_locks(&rp, 1) != 6) { return 5; }
    if (test_ranked_locks(&rp, 0) != 24) { return 6; }

    if (test_inits_on_zero() != 42) { return 7; }
    if (test_linked_list() != 40) { return 8; }

    TaggedVal tv;
    tv.tag = VK_INT;
    tv.u.i = 99;
    if (eval_tagged(&tv) != 99) { return 9; }
    tv.tag = VK_PAIR;
    tv.u.pair = (ValPair){ 13, 29 };
    if (eval_tagged(&tv) != 42) { return 10; }

    return 0;
}
