/* Campaign 11: mvmm_c audit soundness & ergonomic quick wins
 * - ZEUS-036: non-destructive madvise allowed safely; munmap allowed inside __unsafe
 * - ZEUS-037: Darwin OS contracts (mach_absolute_time, mach_timebase_info, kqueue/kevent, pthread_cond_timedwait_relative_np)
 * - ZEUS-038: flow-sensitive struct-field & nested-field null refinement
 * - ZEUS-040: conditional-consume realloc() & _Consumes_on_nonnull on locals and struct fields
 * - ZEUS-043: extended __bounds_proven DBM (x & K, x >> k, memcpy/memset, proved a - b / a + b in _Slice)
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__APPLE__)
#include <mach/mach_time.h>
#include <pthread.h>
#include <sys/event.h>
#include <sys/mman.h>
#include <unistd.h>
#endif

/* --- ZEUS-038: flow-sensitive struct-field & nested-field null refinement --- */
typedef struct _View InnerBuf {
    int *_Nullable ptr;
    size_t len;
} InnerBuf;

typedef struct _View OuterState {
    InnerBuf sub;
    int *_Nullable direct;
    int other_flag;
} OuterState;

static void touch_unrelated(int *__single out) {
    *out += 1;
}

static int test_field_null_refinement(OuterState *__single s) {
    int side = 0;
    int acc = 0;
    if (s->direct != NULL) {
        acc += *s->direct;
        s->other_flag = 1;
        touch_unrelated(&side);
        acc += *s->direct; /* Preserved across disjoint field write & unrelated call */
    }
    if (s->sub.ptr != NULL) {
        acc += *s->sub.ptr;
        s->other_flag = 2;
        acc += *s->sub.ptr; /* Multi-level path s->sub.ptr preserved! */
    }
    return acc + side;
}

/* --- ZEUS-040: conditional-consume realloc() on local + struct field + custom _Consumes_on_nonnull --- */
typedef struct GrowBuf {
    uint8_t *_Owned __counted_by_or_null(cap) _Nullable data;
    size_t cap;
} GrowBuf;

static uint8_t *_Owned _Nullable custom_grow(uint8_t *_Owned _Consumes_on_nonnull _Nullable old_p,
                                             size_t new_sz) {
    uint8_t *_Owned _Nullable nb = realloc(old_p, new_sz);
    if (nb == NULL) {
        /* old_p is STILL live and owned on NULL branch; leave it intact by returning NULL?
         * Wait: callee owns old_p on nonnull; for realloc wrapper, simply forward realloc: */
        return NULL;
    }
    return nb;
}

static int grow_buf_field(GrowBuf *__single gb, size_t new_cap) {
    uint8_t *_Owned _Nullable nb = realloc(gb->data, new_cap);
    if (nb == NULL) {
        /* gb->data is STILL live and owned by gb on OOM! */
        return -1;
    }
    _Set(gb->data, gb->cap, nb, new_cap);
    return 0;
}

static int test_realloc_cond_consume(void) {
    /* 1. Local realloc with OOM branch preserving old owner */
    uint8_t *_Owned _Nullable p = malloc(8u);
    if (p == NULL) { return 1; }
    *p = 11u;
    uint8_t *_Owned _Nullable q = realloc(p, 16u);
    if (q == NULL) {
        free(p); /* p still live on NULL branch! */
        return 1;
    }
    int v1 = (int)*q;
    uint8_t *_Owned _Nullable q2 = custom_grow(q, 32u);
    if (q2 == NULL) {
        free(q);
        return 1;
    }
    int v2 = (int)*q2;
    free(q2);

    /* 2. Struct-field realloc */
    GrowBuf gb = { NULL, 0u };
    if (grow_buf_field(&gb, 16u) != 0) {
        free(_Take(gb.data));
        return 1;
    }
    if (grow_buf_field(&gb, 32u) != 0) {
        free(_Take(gb.data));
        return 1;
    }
    if (gb.data != NULL) {
        gb.data[0] = 7u;
        v2 += (int)gb.data[0];
    }
    free(_Take(gb.data));
    return v1 + v2;
}

/* --- ZEUS-043: DBM bitmask, right-shift, memcpy/memset, proved a - b / a + b in _Slice --- */
static uint32_t dbm_bitmask_shift_proven(const uint32_t *__counted_by(16) lut,
                                         uint32_t x, uint32_t y) __bounds_proven {
    uint32_t m = x & 15u;
    uint32_t s = (y & 63u) >> 2u;
    return lut[m] + lut[s] + lut[x & 7u] + lut[(y & 31u) >> 1u];
}

static uint32_t dbm_slice_sub_add_proven(const uint8_t *__counted_by(cap) buf,
                                         size_t cap, size_t off) __bounds_proven {
    if (off > cap) { return 0u; }
    _Slice(const uint8_t, tail, buf, off, cap - off);
    uint32_t sum = 0u;
    for (size_t i = 0u; i < cap - off; i++) {
        sum += (uint32_t)tail[i];
    }
    return sum;
}

static uint32_t dbm_slice_add_proven(const uint8_t *__counted_by(cap) buf,
                                     size_t cap, size_t a, size_t b) __bounds_proven {
    if (a > 16u || b > 16u || a + b > cap) { return 0u; }
    _Slice(const uint8_t, head, buf, 0u, a + b);
    uint32_t sum = 0u;
    for (size_t i = 0u; i < a + b; i++) {
        sum += (uint32_t)head[i];
    }
    return sum;
}

static uint32_t dbm_memcpy_memset_proven(uint8_t *__counted_by(cap) dst,
                                         const uint8_t *__counted_by(cap) src,
                                         size_t cap, size_t n) __bounds_proven {
    if (n > cap) { return 0u; }
    memset(dst, 0, n);
    memcpy(dst, src, n);
    uint32_t sum = 0u;
    for (size_t i = 0u; i < n; i++) {
        sum += (uint32_t)dst[i];
    }
    return sum;
}

int main(void) {
    int a = 10, b = 25;
    OuterState os = { { &b, 1u }, &a, 0 };
    int r_null = test_field_null_refinement(&os);
    int r_realloc = test_realloc_cond_consume();

    uint32_t lut[16];
    for (uint32_t i = 0u; i < 16u; i++) { lut[i] = i + 1u; }
    uint32_t r_bit = dbm_bitmask_shift_proven(lut, 0x123u, 0x2au);

    uint8_t src_b[12] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
    uint8_t dst_b[12] = { 0 };
    uint32_t r_sub = dbm_slice_sub_add_proven(src_b, 12u, 4u);
    uint32_t r_add = dbm_slice_add_proven(src_b, 12u, 3u, 4u);
    uint32_t r_cpy = dbm_memcpy_memset_proven(dst_b, src_b, 12u, 6u);

    int r_os = 1;
#if defined(__APPLE__)
    /* ZEUS-037: Darwin contracts compile cleanly without __unsafe */
    uint64_t t0 = mach_absolute_time();
    mach_timebase_info_data_t tb_info = { 0, 0 };
    (void)mach_timebase_info(&tb_info);
    int kq = kqueue();
    if (kq >= 0) {
        struct timespec ts = { 0, 0 };
        struct kevent ev;
        (void)kevent(kq, NULL, 0, &ev, 1, &ts);
        (void)kevent(kq, NULL, 0, NULL, 0, NULL);
        close(kq);
    }
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    struct timespec rel = { 0, 1000 };
    pthread_mutex_lock(&mu);
    (void)pthread_cond_timedwait_relative_np(&cv, &mu, &rel);
    pthread_mutex_unlock(&mu);
    pthread_cond_destroy(&cv);
    pthread_mutex_destroy(&mu);
    /* ZEUS-036: non-destructive MADV_WILLNEED allowed safely; munmap allowed inside __unsafe */
    void *_Nullable pg = mmap(NULL, 4096u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    int pg_ok = 0;
    __unsafe { pg_ok = (pg != MAP_FAILED); }
    if (pg_ok && pg != NULL) {
        (void)madvise(pg, 4096u, MADV_WILLNEED);
        __unsafe { (void)munmap(pg, 4096u); }
    }
    r_os = (t0 > 0u && tb_info.denom > 0u) ? 1 : 0;
#endif

    printf("c11:%d,%d,%u,%u,%u,%u,%d\n", r_null, r_realloc, r_bit, r_sub, r_add, r_cpy, r_os);
    return 0;
}
