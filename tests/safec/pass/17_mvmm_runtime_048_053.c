#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#if !defined(__wasi__)
#include <pthread.h>
#endif
#include <safec.h>

/* ZEUS-048: <math.h> isfinite / isnan / isinf */
static int check_vp(float vw, double vh) {
    return (isfinite(vw) && !isnan(vh) && !isinf(vh)) ? 1 : 0;
}

/* ZEUS-049: _Slice passed to __counted_by callee inside __bounds_proven */
__bounds_proven
static void copy_row(uint8_t *__counted_by(n) dst, const uint8_t *__counted_by(n) src, size_t n) {
    for (size_t i = 0u; i < n; i++) {
        dst[i] = src[i];
    }
}

__bounds_proven
static void copy_rect(uint8_t *__counted_by(dst_len) dst, size_t dst_len,
                      const uint8_t *__counted_by(src_len) src, size_t src_len,
                      size_t doff, size_t soff, size_t span_bytes) {
    if (doff > dst_len || span_bytes > dst_len - doff) { return; }
    if (soff > src_len || span_bytes > src_len - soff) { return; }
    _Slice(const uint8_t, srow, src, soff, span_bytes);
    _Slice(uint8_t, drow, dst, doff, span_bytes);
    copy_row(drow, srow, span_bytes);
}

/* ZEUS-050: indirect fn ptr with _Noescape stack slice alongside void *ctx */
typedef int (*WriteRangeFn)(void *_Unchecked _Nullable ctx, uint32_t id,
                            const uint8_t *_Noescape __counted_by(len) buf, size_t len);
typedef struct {
    void *_Unchecked _Nullable ctx;
    WriteRangeFn _Nullable write_range;
} BlobIo;

static int cb_sum_bytes(void *_Unchecked _Nullable ctx, uint32_t id,
                        const uint8_t *_Noescape __counted_by(len) buf, size_t len) {
    (void)ctx;
    int s = (int)id;
    for (size_t i = 0u; i < len; i++) {
        s += (int)buf[i];
    }
    return s;
}

static int write_hdr(const BlobIo *__single io, uint32_t id) {
    uint8_t hdr[8] = { 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u };
    if (io->write_range != NULL) {
        return io->write_range(io->ctx, id, hdr, 8u);
    }
    return 0;
}

/* ZEUS-051: extracted struct fields joined with NULL stay disjoint under [SC0016] */
typedef struct { int *_Owned _Nullable p; int v; } RtState;
typedef struct { int *_Owned _Nullable q; int w; } SnapState;
typedef struct _View { RtState *__single rt; SnapState *__single snap; } ThreadArg;

static void run_worker(RtState *__single r, SnapState *__single s) {
    r->v += 3;
    s->w += 4;
}

static int thread_entry_test(ThreadArg *__single _Nullable a) {
    RtState *__single _Nullable rt = NULL;
    SnapState *__single _Nullable snap = NULL;
    if (a != NULL) {
        rt = a->rt;
        snap = a->snap;
    }
    if (rt != NULL && snap != NULL) {
        run_worker(rt, snap);
        return rt->v + snap->w;
    }
    return -1;
}

/* ZEUS-052: _Empties __counted_by(n) draining stack array of _Owned structs */
typedef struct { int *_Owned _Nullable p; } VtSlot;

static void clear_slots(VtSlot *_Empties __counted_by(n) slots, size_t n) {
    for (size_t i = 0u; i < n; i++) {
        int *_Owned _Nullable x = _Take(slots[i].p);
        if (x != NULL) { free(x); }
    }
}

static int test_stack_owned_array(void) {
    VtSlot staged[4] = { { NULL }, { NULL }, { NULL }, { NULL } };
    int *_Owned _Nullable v = (int *_Owned _Nullable)malloc(sizeof(int));
    if (v == NULL) { return 0; }
    *v = 77;
    staged[1].p = _Take(v);
    const int *__single _Nullable sp = staged[1].p;
    int out = (sp != NULL) ? *sp : 0;
    clear_slots(staged, 4u);
    return out;
}

/* ZEUS-053.2 + 053.3: 128-bit wymix & 64-bit LE byte-load combining */
__extension__ typedef unsigned __int128 u128_t;
static uint64_t wymix64(uint64_t a, uint64_t b) {
    u128_t r = (u128_t)a * (u128_t)b;
    return (uint64_t)r ^ (uint64_t)(r >> 64u);
}

__bounds_proven
static uint64_t fingerprint_le(const uint8_t *__counted_by(len) page, size_t len) {
    uint64_t acc = 0x123456789abcdef0ULL;
    if (len >= 8u) {
        size_t limit = len - 8u;
        for (size_t i = 0u; i <= limit; i += 8u) {
            uint64_t w = (uint64_t)page[i + 0u]
                       | ((uint64_t)page[i + 1u] << 8u)
                       | ((uint64_t)page[i + 2u] << 16u)
                       | ((uint64_t)page[i + 3u] << 24u)
                       | ((uint64_t)page[i + 4u] << 32u)
                       | ((uint64_t)page[i + 5u] << 40u)
                       | ((uint64_t)page[i + 6u] << 48u)
                       | ((uint64_t)page[i + 7u] << 56u);
            acc = wymix64(acc ^ w, 0x9e3779b97f4a7c15ULL);
        }
    }
    return acc;
}

/* ZEUS-053.4: _Inits, pure RO binary expr, static pthread_mutex_t & struct _Guarded_by */
typedef struct { int *_Owned _Nullable buf; } OwnedBox;

static void box_init(OwnedBox *_Inits __single b, int val) {
    int *_Owned _Nullable p = (int *_Owned _Nullable)calloc(1u, sizeof(int));
    if (p != NULL) { *p = val; }
    b->buf = _Take(p);
}

static void box_free(OwnedBox *_Empties __single b) {
    int *_Owned _Nullable p = _Take(b->buf);
    if (p != NULL) { free(p); }
}

__attribute__((pure))
static int peek_val(const int *__single p) { return *p; }

static int sum_two_ro(const int *__counted_by(n) a, size_t n) {
    if (n < 2u) { return 0; }
    return peek_val(&a[0]) + peek_val(&a[1]);
}

#if !defined(__wasi__)
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
typedef struct {
    pthread_mutex_t mu;
    int count _Guarded_by(mu);
} SafeCounter;

static int bump_counter(SafeCounter *__single c) {
    (void)pthread_mutex_lock(&c->mu);
    c->count += 5;
    int r = c->count;
    (void)pthread_mutex_unlock(&c->mu);
    return r;
}
#endif

int main(void) {
    if (check_vp(12.5f, 3.25) != 1) { return 1; }

    uint8_t src[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    uint8_t dst[16] = { 0 };
    copy_rect(dst, 16u, src, 16u, 4u, 2u, 8u);
    if (dst[4] != 3u || dst[11] != 10u) { return 2; }

    BlobIo io = { NULL, cb_sum_bytes };
    if (write_hdr(&io, 6u) != 42) { return 3; }

    RtState rt = { NULL, 10 };
    SnapState snap = { NULL, 20 };
    ThreadArg arg = { &rt, &snap };
    if (thread_entry_test(&arg) != 37) { return 4; }

    if (test_stack_owned_array() != 77) { return 5; }

    uint64_t fp = fingerprint_le(src, 16u);
    if (fp == 0u) { return 6; }

    OwnedBox b;
    box_init(&b, 99);
    int bv = (b.buf != NULL) ? *b.buf : 0;
    box_free(&b);
    if (bv != 99) { return 7; }

    int pair[2] = { 19, 23 };
    if (sum_two_ro(pair, 2u) != 42) { return 8; }

#if !defined(__wasi__)
    (void)pthread_mutex_lock(&g_mu);
    (void)pthread_mutex_unlock(&g_mu);
    SafeCounter sc = { PTHREAD_MUTEX_INITIALIZER, 37 };
    if (bump_counter(&sc) != 42) { return 9; }
#endif

    return 0;
}
