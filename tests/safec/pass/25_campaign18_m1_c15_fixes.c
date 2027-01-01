/* Campaign 18 M1: Regression suite for all 5 Campaign 15 zeus-fuzz bugs:
 *  #1 (P0): _Interface definite initialization (valid init via _Make_interface, _Out, {NULL,NULL})
 *  #2 (P1): Zero-initialized _Interface null-check without spurious SIGTRAP + coupled OptDev narrowing
 *  #3 (P2): DBM relational overflow=warn precision for unsigned/signed subtraction
 *  #4 (P2): __builtin_sub_overflow(hi, lo, &span) DBM bounds proof inside __bounds_proven
 *  #5 (P2): Transitive pure static getters in binary/call expressions without [SC0112] */
#include <safec.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* --- #1 & #2: _Interface definite init, zero-init null checks, & coupled OptDev --- */
typedef struct DevVt {
    int (*read)(void *ctx, uint64_t off);
} DevVt;

typedef struct _Interface DevIface {
    const DevVt *vtable;
    void *ctx;
} DevIface;

typedef struct _Interface OptDevIface {
    const DevVt *_Nullable vtable;
    void *_Nullable ctx;
} OptDevIface;

typedef struct DevImpl {
    int base;
} DevImpl;

static int impl_read(DevImpl *__single d, uint64_t off) {
    return d->base + (int)(off & 7u);
}

typedef struct ImplVt {
    int (*read)(DevImpl *__single d, uint64_t off);
} ImplVt;

static const ImplVt k_impl_vt = { impl_read };

static DevIface make_dev_helper(DevImpl *__single impl) {
    return _Make_interface(DevIface, &k_impl_vt, impl);
}

static int test_iface_null_checks(int mode) {
    DevImpl imp = { 40 };
    DevIface maybe = { NULL, NULL };
    int acc = 0;

    if (maybe.vtable != NULL) {
        acc += maybe.vtable->read(maybe.ctx, 1u);
    }
    if (maybe.vtable) {
        acc += maybe.vtable->read(maybe.ctx, 2u);
    }
    if (!maybe.vtable) {
        acc += 1;
    }

    if (mode != 0) {
        maybe = _Make_interface(DevIface, &k_impl_vt, &imp);
    }
    bool has_vt = (maybe.vtable != NULL);
    if (has_vt) {
        acc += maybe.vtable->read(maybe.ctx, 2u);
    }

    DevIface deferred;
    deferred = _Make_interface(DevIface, &k_impl_vt, &imp);
    acc += deferred.vtable->read(deferred.ctx, 1u);

    DevIface out_dev = make_dev_helper(&imp);
    acc += out_dev.vtable->read(out_dev.ctx, 3u);

    OptDevIface opt = { NULL, NULL };
    if (opt.vtable != NULL) {
        acc += opt.vtable->read(opt.ctx, 0u);
    }
    opt = _Make_interface(OptDevIface, &k_impl_vt, &imp);
    if (opt.vtable != NULL) {
        acc += opt.vtable->read(opt.ctx, 4u);
    }
    return acc;
}

/* --- #3: DBM relational subtraction under -fsafe-c-overflow=warn --- */
static int guarded_add_i32(int a, int b) {
    if (a >= 0 && a <= 1000 && b >= 0 && b <= 1000) {
        return a + b;
    }
    return 0;
}

static uint32_t guarded_sub_u32(uint32_t a, uint32_t b) {
    if (a <= 5000u && b <= 5000u && a >= b) {
        return a - b;
    }
    return 0u;
}

static uint64_t guarded_sub_u64(uint64_t a, uint64_t b) {
    if (a >= b) {
        return a - b;
    }
    return 0u;
}

static int guarded_sub_i32_rel(int a, int b) {
    if (b >= -1000000 && b <= 1000000 && a >= b && a <= b + 100) {
        return a - b;
    }
    return 0;
}

/* --- #4: __builtin_sub_overflow(hi, lo, &span) DBM proof inside __bounds_proven --- */
__bounds_proven
int sum_range_sub_ovf_proven(const uint8_t *__counted_by(cap) buf, size_t cap,
                             size_t hi, size_t lo);
__bounds_proven
int sum_range_sub_ovf_proven(const uint8_t *__counted_by(cap) buf, size_t cap,
                             size_t hi, size_t lo) {
    size_t span = 0u;
    if (__builtin_sub_overflow(hi, lo, &span) || hi > cap) {
        return -1;
    }
    int acc = 0;
    for (size_t i = 0u; i < span; i++) {
        acc += (int)buf[lo + i];
    }
    return acc;
}

__bounds_proven
int copy_range_sub_ovf_proven(uint8_t *__counted_by(cap) dst, size_t cap,
                              const uint8_t *__counted_by(cap) src,
                              size_t hi, size_t lo);
__bounds_proven
int copy_range_sub_ovf_proven(uint8_t *__counted_by(cap) dst, size_t cap,
                              const uint8_t *__counted_by(cap) src,
                              size_t hi, size_t lo) {
    size_t span = 0u;
    bool ov = __builtin_sub_overflow(hi, lo, &span);
    if (ov || hi > cap) {
        return -1;
    }
    memcpy(dst + lo, src + lo, span);
    int acc = 0;
    for (size_t i = 0u; i < span; i++) {
        acc += (int)dst[i + lo];
    }
    return acc;
}

/* --- #5: Transitive pure static getters without [SC0112] --- */
typedef struct Tex {
    uint32_t samples;
    uint32_t fmt;
} Tex;

static uint32_t get_samples(Tex *__single t) { return t->samples; }
static uint32_t get_fmt(Tex *__single t) { return t->fmt; }

static uint32_t get_score(Tex *__single t) {
    return get_samples(t) * 7u + (get_fmt(t) & 63u);
}

static uint32_t get_weighted_score(Tex *__single t) {
    return (get_score(t) + 3u) * 2u + get_samples(t);
}

static uint32_t combine_scores(uint32_t x, uint32_t y) {
    return x * 10u + y;
}

int main(void) {
    int r1a = test_iface_null_checks(0);
    int r1b = test_iface_null_checks(1);
    int r1 = r1a + r1b;

    int s_add = guarded_add_i32(12, 30);
    uint32_t s_u32 = guarded_sub_u32(120u, 75u);
    uint64_t s_u64 = guarded_sub_u64(90u, 40u);
    int s_i32 = guarded_sub_i32_rel(55, 10);
    int r2 = s_add + (int)s_u32 + (int)s_u64 + s_i32;

    uint8_t src[8] = { 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u };
    uint8_t dst[8] = { 0u };
    int r3a = sum_range_sub_ovf_proven(src, 8u, 6u, 2u);
    int r3b = copy_range_sub_ovf_proven(dst, 8u, src, 7u, 3u);
    int r3c = sum_range_sub_ovf_proven(src, 8u, 2u, 6u);
    int r3 = r3a + r3b + r3c;

    Tex a = { 8u, 80u };
    Tex b = { 1u, 40u };
    int cmp = (get_score(&a) >= get_score(&b)) ? 1 : 0;
    uint32_t r4 = (uint32_t)cmp + combine_scores(get_weighted_score(&a), get_weighted_score(&b));

    printf("c18m1:%d,%d,%d,%u\n", r1, r2, r3, r4);
    return 0;
}
