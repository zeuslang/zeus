#include <safec.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* C5: Path-sensitive "fallback to local default" pointer provenance */
struct Limits {
    int max_items;
    int max_bytes;
};

static int use_limits(const struct Limits *p) {
    return p->max_items + p->max_bytes;
}

static int test_fallback_if(const struct Limits *_Nullable lim) {
    struct Limits fallback = { 100, 4096 };
    if (!lim) { lim = &fallback; }
    return use_limits(lim);
}

static int test_fallback_ternary(const struct Limits *_Nullable lim) {
    struct Limits fallback = { 200, 8192 };
    return use_limits(lim ? lim : &fallback);
}

static int test_fallback_owned(int alloc_it) {
    struct Limits *_Owned _Nullable owned = NULL;
    if (alloc_it) {
        owned = calloc(1u, sizeof(struct Limits));
        if (owned != NULL) {
            owned->max_items = 7;
            owned->max_bytes = 11;
        }
    }
    struct Limits fallback = { 50, 60 };
    const struct Limits *_Nullable lim = owned;
    if (!lim) { lim = &fallback; }
    int res = use_limits(lim);
    if (owned != NULL) { free(_Take(owned)); }
    return res;
}

/* C7: Anonymous inner struct referencing enclosing count field */
struct _View AnonInnerBuf {
    size_t n;
    struct {
        int *__counted_by(n) items;
    };
};

static int sum_anon_inner(const struct AnonInnerBuf *b) {
    int s = 0;
    for (size_t i = 0u; i < b->n; i++) {
        s += b->items[i];
    }
    return s;
}

/* C9: __builtin_counted_by_ref + strnlen + restored upstream safec.h aliases */
struct _View CountedBuf {
    size_t count;
    int *__counted_by(count) data;
};

static size_t test_counted_by_ref(struct CountedBuf *b) {
#if defined(__SAFE_C__)
    size_t cur = *__builtin_counted_by_ref(b->data);
    __unsafe {
        size_t *cp = __builtin_counted_by_ref(b->data);
        *cp = cur;
    }
    return cur;
#else
    return b->count;
#endif
}

static size_t test_strnlen_modes(const char *__null_terminated nt,
                                 const char *__counted_by(n) buf, size_t n) {
    return strnlen(nt, 32u) + strnlen(buf, n);
}

enum AliasKind { AK_INT = 1, AK_LONG = 2 };

struct AliasTagged {
    enum AliasKind kind;
    union _Tagged_by(kind) {
        int iv _When(AK_INT);
        long lv _When(AK_LONG);
    } u;
};

struct _Capability("mutex") AliasMtx { int v; };
__unsafe static void alias_lock(struct AliasMtx *m) _Acquires(m) { m->v = 1; }
__unsafe static void alias_unlock(struct AliasMtx *m) _Releases(m) { m->v = 0; }

struct AliasGuarded {
    struct AliasMtx mtx;
    const int *_Static ptr _Pt_guarded_by(mtx);
};

static int read_pt_guarded(const struct AliasGuarded *g) _Requires(g->mtx) {
    return *g->ptr;
}

__bounds_unproven
static int read_unproven_ok(const int *__counted_by(n) a, size_t n, size_t idx) {
    if (idx >= n) { return 0; }
    return a[idx];
}

int main(void) {
    struct Limits l = { 3, 4 };
    int acc = test_fallback_if(NULL) + test_fallback_if(&l);
    acc += test_fallback_ternary(NULL) + test_fallback_ternary(&l);
    acc += test_fallback_owned(0);
    acc += test_fallback_owned(1);

    int arr[3] = { 10, 20, 30 };
    struct AnonInnerBuf ab = { 3u, { arr } };
    acc += sum_anon_inner(&ab);

    struct CountedBuf cb = { 3u, arr };
    acc += (int)test_counted_by_ref(&cb);

    char raw_buf[4] = { 'a', 'b', 'c', '\0' };
    acc += (int)test_strnlen_modes("hello", raw_buf, 4u);

    struct AliasTagged at;
    at.kind = AK_INT;
    at.u.iv = 42;
    if (at.kind == AK_INT) { acc += at.u.iv; }

    static const int k_target = 9;
    struct AliasGuarded ag = { { 0 }, &k_target };
    alias_lock(&ag.mtx);
    acc += read_pt_guarded(&ag);
    alias_unlock(&ag.mtx);

    acc += read_unproven_ok(arr, 3u, 1u);

    __unsafe {
        const char *__null_terminated nt = "xy";
        const char *__indexable ix = __unsafe_null_terminated_to_indexable(nt);
        const char *__null_terminated nt2 = __unsafe_null_terminated_from_indexable(ix);
        acc += (int)strnlen(nt2, 8u);
    }

    return acc > 0 ? 0 : 1;
}
