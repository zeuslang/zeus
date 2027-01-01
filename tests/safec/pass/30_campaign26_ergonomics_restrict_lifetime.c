/* Campaign 26 Safe C ergonomics, restrict aliasing, and _Lifetime_bound positive tests.
 * Verified to compile cleanly with both:
 *   - cc -std=c11 -Wall -Wextra -Werror -Iinclude/zeus_builtin
 *   - zeus -fsafe-c (-O0/-O1/-O2/-run)
 */
#include <assert.h>
#include <safec.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 1. macOS/Linux/Windows assert() narrowing on _Nullable pointers & _Noreturn */
static int assert_narrow_test(const int *_Nullable p) {
    assert(p != NULL);
    return *p;
}

static int assert_field_narrow_test(const int *_Nonnull a, const int *_Nullable b) {
    assert(a != NULL);
    assert(b != NULL);
    return *a + *b;
}

static _Noreturn void my_fatal_abort(void) {
    abort();
}

static int noreturn_narrow_test(const int *_Nullable p) {
    if (p == NULL) {
        my_fatal_abort();
    }
    return *p;
}

/* 2. va_list initialization via va_start / va_copy / va_end (zero [SC0018]) */
__attribute__((format(printf, 3, 4)))
static int fmt_twice(char *__counted_by(cap) buf, size_t cap, const char *fmt, ...) {
    va_list ap;
    va_list cpy;
    va_start(ap, fmt);
    va_copy(cpy, ap);
    int n1 = vsnprintf(buf, cap, fmt, ap);
    int n2 = vsnprintf(buf, cap, fmt, cpy);
    va_end(cpy);
    va_end(ap);
    return n1 + n2;
}

/* 3. Field-sensitive [SC0112] on s.f, p->f, multi-hop a->b->c, and union-nested structs */
typedef struct FieldPair {
    int pos;
    int len;
    int arr[4];
    struct FieldPair *_Owned _Nullable child;
} FieldPair;

typedef struct NestedStack {
    int start;
    int top;
    int end;
} NestedStack;

typedef struct NestedDoc {
    NestedStack nodes;
} NestedDoc;

typedef struct _View NestedEmitter {
    NestedDoc *doc;
} NestedEmitter;

static FieldPair *_Owned _Nullable keep_child(FieldPair *_Owned _Nullable c) {
    return c;
}

static int field_sensitive_eval_order(FieldPair *r) {
    r->pos = r->len = 0;
    r->arr[0] = ++r->pos;
    r->arr[1] = ++r->len;
    int sum = (r->pos++) + (r->len++);
    r->child = keep_child(_Take(r->child));

    FieldPair local = { 1, 2, { 0, 0, 0, 0 }, NULL };
    local.pos = ++local.len;
    sum += (local.pos++) + (local.len++);

    NestedDoc doc = { { 1, 2, 3 } };
    NestedEmitter em = { &doc };
    em.doc->nodes.start = em.doc->nodes.top = em.doc->nodes.end = 0;
    return sum + r->arr[0] + r->arr[1] + em.doc->nodes.end;
}

/* 4. Struct-stored allocator & deallocator function pointers (zero [SC0118]/[SC0117]) */
typedef struct AllocHooks {
    void *_Owned _Nullable (*_Nonnull alloc_fn)(size_t sz);
    void (*_Nonnull free_fn)(void *_Owned _Nullable ptr);
} AllocHooks;

static void *_Owned _Nullable hook_alloc_wrap(size_t sz) {
    return malloc(sz);
}

static void hook_free_wrap(void *_Owned _Nullable ptr) {
    free(ptr);
}

typedef struct HookItem {
    int value;
    int *_Nullable aux;
} HookItem;

static int allocator_hooks_test(const AllocHooks *hooks) {
    HookItem *_Owned _Nullable item = (HookItem *)hooks->alloc_fn(sizeof(HookItem));
    if (item == NULL) { return 0; }
    item->value = 42;
    item->aux = NULL;
    int v = item->value;
    hooks->free_fn(item);
    return v;
}

/* 5. Standard POSIX struct in6_addr byte/word view union (zero [SC0146]/[SC0118]) */
struct in6_addr {
    union {
        uint8_t __u6_addr8[16];
        uint16_t __u6_addr16[8];
        uint32_t __u6_addr32[4];
    } __u6_addr;
};

static int check_v4mapped_style(const struct in6_addr *a) {
    return (*(const uint32_t *)(const void *)(&a->__u6_addr.__u6_addr8[0]) == 0u) &&
           (*(const uint32_t *)(const void *)(&a->__u6_addr.__u6_addr8[4]) == 0u) &&
           (*(const uint32_t *)(const void *)(&a->__u6_addr.__u6_addr8[8]) == 0xffff0000u);
}

/* 6. Valid ISO C11 `restrict` call sites & local bindings (zero false positives) */
static void copy_restrict(int *restrict __counted_by(n) dst,
                          const int *restrict __counted_by(n) src, size_t n) {
    for (size_t i = 0u; i < n; i++) {
        dst[i] = src[i];
    }
}

static int dot_const_restrict(const int *restrict __counted_by(n) a,
                              const int *restrict __counted_by(n) b, size_t n) {
    int s = 0;
    for (size_t i = 0u; i < n; i++) {
        s += a[i] * b[i];
    }
    return s;
}

static void swap_restrict(int *restrict a, int *restrict b) {
    int tmp = *a;
    *a = *b;
    *b = tmp;
}

static int restrict_valid_test(void) {
    int buf[8] = { 1, 2, 3, 4, 0, 0, 0, 0 };
    /* Disjoint slices of same array */
    copy_restrict(buf + 4, buf, 4u);
    /* Aliasing const-only restrict parameters is valid ISO C11 6.7.3.1p4 */
    int d = dot_const_restrict(buf, buf, 4u);
    /* Disjoint struct fields */
    FieldPair fp = { 10, 20, { 0, 0, 0, 0 }, NULL };
    swap_restrict(&fp.pos, &fp.len);
    /* Local restrict with disjoint offsets */
    int *restrict left = buf;
    int *restrict right = buf + 4;
    left[0] += 1;
    right[0] += 2;
    /* Single-pointer local restrict mutation (original alias untouched) */
    int y = 5;
    int *py = &y;
    {
        int *restrict ry = py;
        *ry = 9;
    }
    return d + fp.pos + left[0] + right[0] + y;
}

/* 7. Valid `_Lifetime_bound` usage */
typedef struct Slice {
    const char *ptr;
    size_t len;
} Slice;

static const Slice g_slice = { "zeus", 4u };

static const char *slice_ptr(const Slice *s _Lifetime_bound) {
    return s->ptr;
}

static const char *lookup_with_key(const Slice *table _Lifetime_bound, const char *key) {
    (void)key;
    return table->ptr;
}

static const char *forward_caller_slice(const Slice *s) {
    return slice_ptr(s);
}

static const char *lookup_global_with_local_key(void) {
    char key[8] = "abc";
    /* key is a stack local, but only `table` is _Lifetime_bound -> safe to return! */
    return lookup_with_key(&g_slice, key);
}

int main(void) {
    int x = 11;
    int y = 13;
    int r1a = assert_narrow_test(&x);
    int r1b = assert_field_narrow_test(&x, &y);
    int r1c = noreturn_narrow_test(&x);
    int r1 = r1a + r1b + r1c;

    char tmp[32];
    int r2 = fmt_twice(tmp, sizeof(tmp), "v=%d", 7);

    FieldPair fp = { 0, 0, { 0, 0, 0, 0 }, NULL };
    int r3 = field_sensitive_eval_order(&fp);
    free(_Take(fp.child));

    AllocHooks hooks = { hook_alloc_wrap, hook_free_wrap };
    int r4 = allocator_hooks_test(&hooks);

    struct in6_addr addr;
    memset(&addr, 0, sizeof(addr));
    addr.__u6_addr.__u6_addr8[10] = 0xffu;
    addr.__u6_addr.__u6_addr8[11] = 0xffu;
    int r5 = check_v4mapped_style(&addr);

    int r6 = restrict_valid_test();
    const char *p1 = forward_caller_slice(&g_slice);
    const char *p2 = lookup_global_with_local_key();
    int r7 = (int)p1[0] + (int)p2[0];

    printf("c26=%d,%d,%d,%d,%d,%d,%d\n", r1, r2, r3, r4, r5, r6, r7);
    return 0;
}
