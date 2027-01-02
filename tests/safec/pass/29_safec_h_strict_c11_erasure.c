/* Exhaustive <safec.h> strict ISO C11 macro-erasability audit test.
 * Exercises every macro in include/zeus_builtin/safec.h and verifies that the
 * exact same translation unit compiles with zero warnings under both:
 *   - cc -std=c11 -Wall -Wextra -Werror -Wpedantic -Iinclude/zeus_builtin
 *   - zeus -fsafe-c (-O0 / -O1 / -O2 / -run) and plain zeus -O2
 */
#ifdef SAFEC_INCLUDE_FIRST
#include <safec.h>
#endif

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#ifndef SAFEC_INCLUDE_FIRST
#include <safec.h>
#endif

/* ---------- 1. Escape hatch, nullability, and spatial bounds ---------- */
static int sum_counted(const int *__counted_by(n) _Nonnull a, size_t n) {
    int s = 0;
    for (size_t i = 0u; i < n; i++) { s += a[i]; }
    return s;
}

static int sum_counted_opt(const int *__counted_by_or_null(n) _Nullable a, size_t n) {
    if (a == NULL) { return 0; }
    int s = 0;
    for (size_t i = 0u; i < n; i++) { s += a[i]; }
    return s;
}

static uint32_t sum_sized(const uint8_t *__sized_by(n) _Null_unspecified buf, size_t n) {
    if (buf == NULL) { return 0u; }
    uint32_t s = 0u;
    for (size_t i = 0u; i < n; i++) { s += buf[i]; }
    return s;
}

static uint32_t sum_sized_opt(const uint8_t *__sized_by_or_null(n) _Nullable buf, size_t n) {
    if (buf == NULL) { return 0u; }
    uint32_t s = 0u;
    for (size_t i = 0u; i < n; i++) { s += buf[i]; }
    return s;
}

static int sum_ended(const int *__ended_by(end) p, const int *end) {
    int s = 0;
    for (const int *__bidi_indexable it = p; it < end; it++) {
        s += *it;
    }
    return s;
}

static size_t len_term_zero(const char *__null_terminated s) {
    size_t n = 0u;
    while (s[n] != '\0') { n++; }
    return n;
}

static size_t len_term_custom(const uint8_t *__terminated_by(0xff) s) {
    size_t n = 0u;
    while (s[n] != 0xffu) { n++; }
    return n;
}

static int exercise_spatial_intrinsics(int *__single single_p) {
    char cbuf[5] = { 'z', 'e', 'u', 's', '\0' };
    const char *__null_terminated _Nullable nt = NULL;
    int forged_v = 0;
    int arr[4] = { 10, 20, 30, 40 };

    __unsafe {
        int *__unsafe_indexable raw = arr;
        int *__single s1 = __unsafe_forge_single(int *, single_p);
        int *__bidi_indexable bi = __unsafe_forge_bidi_indexable(int *, raw, sizeof(arr));
        forged_v = *s1 + bi[2];
        nt = __unsafe_forge_null_terminated(const char *, cbuf);
        const char *__indexable idx1 = __null_terminated_to_indexable(nt);
        const char *__indexable idx2 = __unsafe_null_terminated_to_indexable(nt);
        const char *__null_terminated nt2 = __unsafe_null_terminated_from_indexable(idx2);
        forged_v += (int)len_term_zero(nt2) + (int)(idx1[0] == 'z');
    }

    size_t cnt = 4u;
    int *__counted_by(cnt) p = arr;
    _Set(p, cnt, arr + 1, 3u);
    _Slice(int, sub, p, 1u, 2u);
    forged_v += sub[0] + sub[1] + (int)cnt;
    return forged_v;
}

/* ---------- 2. Ownership, handles, and lifetime qualifiers ---------- */
static _Atomic int g_handle_closed = 0;

static void close_res_handle(int h) {
    g_handle_closed += h;
}

typedef _Owned_handle(close_res_handle, -1) int ResHandle;
typedef int _Owned_by(close_res_handle, -1) ResHandleBy;

typedef struct OwnedBox {
    int *_Owned _Nullable ptr;
} OwnedBox;

typedef struct HandleBox {
    ResHandle fd;
} HandleBox;

static void box_init(OwnedBox *__single _Inits b) {
    b->ptr = NULL;
}

static int box_init_cond(OwnedBox *__single _Inits_on_zero b, int val) {
    int *_Owned _Nullable m = malloc(sizeof(int));
    if (m == NULL) { return -1; }
    *m = val;
    b->ptr = _Take(m);
    return 0;
}

static void box_clear(OwnedBox *__single _Empties b) {
    if (b->ptr != NULL) { free(_Take(b->ptr)); }
}

static void custom_free_int(int *_Owned_by(custom_free_int) _Nullable p) {
    if (p != NULL) {
        __unsafe { free(p); }
    }
}

static int *_Owned _Nullable custom_replace(int *_Owned _Consumes_on_nonnull _Nullable old_p,
                                            int val) {
    int *_Owned _Nullable np = malloc(sizeof(int));
    if (np == NULL) { return NULL; }
    *np = val;
    if (old_p != NULL) { free(_Take(old_p)); }
    return _Take(np);
}

static const char *_Static get_static_tag(void) {
    return "zeus";
}

static int call_noescape(int (*_Noescape fn)(void *_Unchecked _Nullable, int),
                         void *_Unchecked _Nullable ctx, int x) {
    return fn(ctx, x);
}

static int add_one_cb(void *_Unchecked _Nullable ctx, int x) {
    (void)ctx;
    return x + 1;
}

static const char *borrow_lifetime_bound(const char *s _Lifetime_bound) {
    return s;
}

static const char g_scratch[8] = "ok";
static const char *_Until_next_call peek_scratch(void) {
    return g_scratch;
}

static int exercise_ownership(void) {
    int acc = 0;

    ResHandle rh = 9;
    acc += rh;
    close_res_handle(_Take(rh));

    ResHandleBy rh2 = 4;
    acc += rh2;
    close_res_handle(_Take_handle(rh2, -1));

    HandleBox hb = { 11 };
    acc += hb.fd;
    close_res_handle(_Take_handle(hb.fd, -1));
    if (hb.fd != -1) {
        close_res_handle(_Take_handle(hb.fd, -1));
    }

    OwnedBox b1;
    box_init(&b1);
    box_clear(&b1);

    OwnedBox b2 = { NULL };
    if (box_init_cond(&b2, 12) == 0) {
        if (b2.ptr != NULL) { acc += *b2.ptr; }
        box_clear(&b2);
    }

    int *_Owned_by(custom_free_int) _Nullable ob = NULL;
    __unsafe { ob = (int *)malloc(sizeof(int)); }
    if (ob != NULL) {
        *ob = 5;
        acc += *ob;
        custom_free_int(_Take(ob));
    }

    int *_Owned _Nullable p = malloc(sizeof(int));
    if (p != NULL) {
        *p = 3;
        int *_Owned _Nullable q = custom_replace(p, 7);
        if (q != NULL) {
            acc += *q;
            free(_Take(q));
        } else {
            free(_Take(p));
        }
    }

    const char *st = get_static_tag();
    acc += (int)borrow_lifetime_bound(st)[0];
    acc += call_noescape(add_one_cb, NULL, 4);
    const char *sc = peek_scratch();
    acc += (int)sc[0];
    return acc;
}

/* ---------- 3. Views, interfaces, private fields, and tagged unions ---------- */
typedef struct _View IntSpan {
    const int *__counted_by(len) data;
    size_t len;
} IntSpan;

typedef struct ReaderVt {
    int (*read)(void *ctx, int k);
} ReaderVt;

typedef struct _Interface ReaderIface {
    const ReaderVt *vtable;
    void *ctx;
} ReaderIface;

typedef struct ConstReaderVt {
    int (*read)(const void *ctx, int k);
} ConstReaderVt;

typedef struct _Interface ConstReaderIface {
    const ConstReaderVt *vtable;
    const void *ctx;
} ConstReaderIface;

typedef struct ConcreteReader {
    int bias _Private;
} ConcreteReader;

static int concrete_read(ConcreteReader *__single r, int k) {
    return r->bias + k;
}

static int concrete_cread(const ConcreteReader *__single r, int k) {
    return r->bias + k * 2;
}

typedef struct ConcreteReaderVt {
    int (*read)(ConcreteReader *__single r, int k);
} ConcreteReaderVt;

typedef struct ConcreteConstReaderVt {
    int (*read)(const ConcreteReader *__single r, int k);
} ConcreteConstReaderVt;

static const ConcreteReaderVt k_reader_vt = { concrete_read };
static const ConcreteConstReaderVt k_creader_vt = { concrete_cread };

typedef enum TagKind { TK_A = 1, TK_B = 2, TK_C = 3 } TagKind;

typedef struct TaggedA {
    TagKind kind;
    union _Tagged_union(kind) {
        int a _When(TK_A, TK_B);
        long b _When(TK_C);
    } u;
} TaggedA;

typedef struct TaggedB {
    TagKind kind;
    union _Tagged_by(kind) {
        int x _When(TK_A);
        int y _When(TK_B, TK_C);
    } u;
} TaggedB;

static int exercise_structs_and_interfaces(void) {
    int nums[3] = { 2, 4, 6 };
    IntSpan sp = { nums, 3u };
    int acc = sum_counted(sp.data, sp.len);

    ConcreteReader cr = { 10 };
    ReaderIface ri = _Make_interface(ReaderIface, &k_reader_vt, &cr);
    acc += ri.vtable->read(ri.ctx, 5);

    const ConcreteReader ccr = { 20 };
    ConstReaderIface cri = _Make_interface(ConstReaderIface, &k_creader_vt, &ccr);
    acc += cri.vtable->read(cri.ctx, 3);

    TaggedA ta;
    ta.kind = TK_A;
    ta.u.a = 11;
    TaggedB tb;
    tb.kind = TK_B;
    tb.u.y = 13;
    if (ta.kind == TK_A) { acc += ta.u.a; }
    if (tb.kind == TK_B) { acc += tb.u.y; }
    return acc;
}

/* ---------- 4. Typed arena pools ---------- */
typedef struct PoolNode {
    int val;
    struct PoolNode *_In_pool _Nullable next;
} PoolNode;

typedef struct SimplePool {
    PoolNode nodes[4];
    size_t used;
} SimplePool;

__unsafe static PoolNode *_In_pool _Nullable pool_alloc(SimplePool *__single p, int v) {
    if (p->used >= 4u) { return NULL; }
    PoolNode *n = &p->nodes[p->used++];
    n->val = v;
    n->next = NULL;
    return n;
}

static void pool_link_nodes(SimplePool *__single p,
                            PoolNode *_In_pool_of(p) a,
                            PoolNode *_In_pool_of(p) b) {
    (void)p;
    a->next = b;
}

static void pool_reset(SimplePool *__single _Resets_pool p) {
    p->used = 0u;
}

static int read_zeroed(const int *_Zeroed p) {
    return *p;
}

static int exercise_pool(void) {
    SimplePool pool = { { { 0, NULL }, { 0, NULL }, { 0, NULL }, { 0, NULL } }, 0u };
    PoolNode *_In_pool_of(pool) _Nullable a = pool_alloc(&pool, 10);
    PoolNode *_In_pool_of(pool) _Nullable b = pool_alloc(&pool, 20);
    int acc = 0;
    if (a != NULL && b != NULL) {
        pool_link_nodes(&pool, a, b);
        acc += a->val + b->val;
    }
    pool_reset(&pool);
    int z = 0;
    acc += read_zeroed(&z);
    return acc;
}

/* ---------- 5. Threads, locks, and capabilities ---------- */
struct _Capability("mutex") TestMutex { int locked; };

__unsafe static void mtx_lock(struct TestMutex *__single m) _Acquires_lock(m) { m->locked = 1; }
__unsafe static void mtx_unlock(struct TestMutex *__single m) _Releases_lock(m) { m->locked = 0; }
__unsafe static void mtx_lock2(struct TestMutex *__single m) _Acquires(m) { m->locked = 1; }
__unsafe static void mtx_unlock2(struct TestMutex *__single m) _Releases(m) { m->locked = 0; }

typedef struct LockBox {
    struct TestMutex outer _Lock_rank(1);
    struct TestMutex inner _Lock_rank(2);
    int val _Guarded_by(outer);
    int inner_val _Guarded_by(inner);
    const int *_Static pt_val _Pt_guarded_by(inner);
} LockBox;

static int read_outer(const LockBox *__single lb) _Requires_lock(lb->outer) {
    return lb->val;
}

static int read_inner(const LockBox *__single lb) _Requires(lb->inner) {
    return lb->inner_val + *lb->pt_val;
}

static int consume_send(int *_Owned _Send p) {
    int v = *p;
    free(p);
    return v;
}

static const int k_pt_target = 0;

static struct TestMutex g_ord_b;
static struct TestMutex g_ord_a _Acquired_before(g_ord_b) = { 0 };
static struct TestMutex g_ord_b = { 0 };
static struct TestMutex g_ord_c _Acquired_after(g_ord_b) = { 0 };

static void exercise_lock_order(void) _Excludes(&g_ord_a, &g_ord_b, &g_ord_c) {
    mtx_lock(&g_ord_a);
    mtx_lock(&g_ord_b);
    mtx_lock(&g_ord_c);
    mtx_unlock(&g_ord_c);
    mtx_unlock(&g_ord_b);
    mtx_unlock(&g_ord_a);
}

static int exercise_locks_and_send(void) {
    LockBox lb = { { 0 }, { 0 }, 7, 15, &k_pt_target };
    mtx_lock(&lb.outer);
    int v1 = read_outer(&lb);
    mtx_lock2(&lb.inner);
    int v2 = read_inner(&lb);
    mtx_unlock2(&lb.inner);
    mtx_unlock(&lb.outer);
    exercise_lock_order();

    int *_Owned _Nullable sp = malloc(sizeof(int));
    int v3 = 0;
    if (sp != NULL) {
        *sp = 9;
        v3 = consume_send(_Take(sp));
    }
    return v1 + v2 + v3;
}

/* ---------- 6. Static proofs, contracts, and type/function attributes ---------- */
typedef struct _No_padding _Must_init PackedPair {
    uint32_t a;
    uint32_t b;
} PackedPair;

typedef _Distinct uint32_t DistinctA;
typedef ZB_DISTINCT uint32_t DistinctB;

__bounds_proven
static int proven_sum(const int *__counted_by(n) a, size_t n) _Pre(n <= 16u) _Post(_Result >= 0) {
    int s = 0;
    for (size_t i = 0u; i < n; i++) {
        if (a[i] > 0) { s += a[i]; }
    }
    if (s < 0) { return 0; }
    return s;
}

__bounds_unproven
static int unproven_helper(const int *__counted_by(n) a, size_t n) {
    return (n > 0u) ? a[0] : 0;
}

__unsafe _No_bounds_checks
static int unchecked_first(const int *__counted_by(n) a, size_t n) {
    return (n > 0u) ? a[0] : 0;
}

_Pure _Nodiscard _No_recurse
static int pure_add(int a, int b) _Pre(a >= 0 && b >= 0) _Post(_Result >= 0) {
    int r = a + b;
    return r >= 0 ? r : 0;
}

_Must_use
static int must_use_inc(int x) {
    return x + 1;
}

_Deprecated("use new_helper instead")
static int old_helper(int x) {
    return x + 1;
}

_Allow_deprecated
static int call_old_helper(int x) {
#if !defined(__SAFE_C__) && (defined(__clang__) || defined(__GNUC__))
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
    int r = old_helper(x);
#if !defined(__SAFE_C__) && (defined(__clang__) || defined(__GNUC__))
#pragma GCC diagnostic pop
#endif
    return r;
}

static void dir_params(const int *__single _In in_p,
                       int *__single _Out out_p,
                       int *__single _Inout io_p) {
    *out_p = *in_p + *io_p;
    *io_p += 1;
}

static int exercise_contracts(void) {
    int a[4] = { 1, 2, 3, 4 };
    int acc = proven_sum(a, 4u);
    acc += unproven_helper(a, 4u) - a[0];
    acc += unchecked_first(a, 4u);
    acc += pure_add(3, 4);
    (void)must_use_inc(10);
    acc += must_use_inc(1);
    acc += call_old_helper(6);

    int in_v = 10, out_v = 0, io_v = 2;
    dir_params(&in_v, &out_v, &io_v);
    acc += out_v + io_v;

    PackedPair pp = { 4u, 5u };
    DistinctA da = (DistinctA)pp.a;
    DistinctB db = (DistinctB)pp.b;
    acc += (int)((uint32_t)da + (uint32_t)db);
    return acc;
}

int main(void) {
    int arr[4] = { 1, 2, 3, 4 };
    uint8_t bytes[4] = { 1u, 2u, 3u, 4u };
    uint8_t term_arr[4] = { 10u, 20u, 30u, 0xffu };
    int single_v = 5;

    int total = 0;
    total += sum_counted(arr, 4u);
    total += sum_counted_opt(arr, 4u) + sum_counted_opt(NULL, 0u);
    total += (int)sum_sized(bytes, 4u) + (int)sum_sized_opt(bytes, 4u) + (int)sum_sized_opt(NULL, 0u);
    total += sum_ended(arr, arr + 4);
    total += (int)len_term_zero("abc") + (int)len_term_custom(term_arr);
    total += exercise_spatial_intrinsics(&single_v);
    total += exercise_ownership();
    total += exercise_structs_and_interfaces();
    total += exercise_pool();
    total += exercise_locks_and_send();
    total += exercise_contracts();
    total += g_handle_closed;

    printf("safec_c11_erasure=%d\n", total);
    return 0;
}
