#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* C8.1: Counted non-__bounds_proven Safe C loops (size_t, int, uint8_t, min-clamped,
 * multi-array store, early-exit soundness, 0-trip soundness, and alloca alias soundness). */

__attribute__((noinline))
static uint32_t sum_unchecked_n(const uint32_t *__counted_by(len) arr, size_t len, size_t n) {
    uint32_t acc = 0u;
    for (size_t i = 0u; i < n; i++) {
        acc += arr[i];
    }
    return acc;
}

__attribute__((noinline))
static uint32_t sum_min_clamped(const uint32_t *__counted_by(len) arr, size_t len, size_t cap) {
    size_t n = (cap < len) ? cap : len;
    uint32_t acc = 0u;
    for (size_t i = 0u; i < n; i++) {
        acc += arr[i];
    }
    return acc;
}

__attribute__((noinline))
static void scale_pair(uint32_t *__counted_by(len) dst, const uint32_t *__counted_by(len) src,
                       size_t len, size_t n) {
    for (size_t i = 0u; i < n; i++) {
        dst[i] = src[i] * 3u + 1u;
    }
}

__attribute__((noinline))
static uint32_t sum_int_iv(const uint32_t *__counted_by(len) arr, size_t len, int n) {
    uint32_t acc = 0u;
    for (int i = 0; i < n; i++) {
        acc += arr[i];
    }
    return acc;
}

__attribute__((noinline))
static uint32_t sum_u8(const uint8_t *__counted_by(len) arr, size_t len, size_t n) {
    uint32_t acc = 0u;
    for (size_t i = 0u; i < n; i++) {
        acc += (uint32_t)arr[i];
    }
    return acc;
}

/* Early exit MUST NOT widen bounds check to preheader (n=10 > len=4, breaks at i=2!). */
__attribute__((noinline))
static size_t find_early_exit(const uint32_t *__counted_by(len) arr, size_t len,
                              size_t n, uint32_t target) {
    for (size_t i = 0u; i < n; i++) {
        if (arr[i] == target) {
            return i;
        }
    }
    return n;
}

/* Escape-aware alias soundness: local array vs incoming arg pointer (disjoint) AND
 * escaped local pointer aliasing check (must NOT mis-optimize when pointer escapes!). */
__attribute__((noinline))
static uint32_t alias_disjoint_local_vs_arg(const uint32_t *__counted_by(n) in_arr, size_t n) {
    uint32_t scratch[4] = { 0u, 0u, 0u, 0u };
    uint32_t total = 0u;
    for (size_t i = 0u; i < n; i++) {
        for (size_t k = 0u; k < 4u; k++) {
            scratch[k] = in_arr[i] + (uint32_t)k;
        }
        total += scratch[0] + scratch[1] + scratch[2] + scratch[3];
    }
    return total;
}

__attribute__((noinline))
static void mutate_via_ptr(uint32_t *__single p, uint32_t v) {
    *p = v;
}

__attribute__((noinline))
static uint32_t alias_escaped_local(uint32_t init) {
    uint32_t local[2] = { init, init + 1u };
    uint32_t a = local[0];
    mutate_via_ptr(&local[0], init + 10u);
    uint32_t b = local[0];
    return a + b;
}

int main(void) {
    uint32_t src[20];
    uint32_t dst[20];
    uint8_t bytes[12];
    for (size_t i = 0u; i < 20u; i++) {
        src[i] = (uint32_t)(i + 1u);
        dst[i] = 0u;
    }
    for (size_t i = 0u; i < 12u; i++) {
        bytes[i] = (uint8_t)(i + 2u);
    }

    uint32_t s1 = sum_unchecked_n(src, 20u, 20u);
    uint32_t s0 = sum_unchecked_n(src, 20u, 0u);
    uint32_t sm = sum_min_clamped(src, 20u, 99u);
    uint32_t sm2 = sum_min_clamped(src, 20u, 5u);
    scale_pair(dst, src, 20u, 20u);
    scale_pair(dst, src, 20u, 0u);
    uint32_t si = sum_int_iv(src, 20u, 20);
    uint32_t sineg = sum_int_iv(src, 20u, -7);
    uint32_t sb = sum_u8(bytes, 12u, 12u);
    size_t idx = find_early_exit(src, 4u, 100u, 3u);
    uint32_t ad = alias_disjoint_local_vs_arg(src, 4u);
    uint32_t ae = alias_escaped_local(5u);

    printf("c81:%u,%u,%u,%u,%u,%u,%u,%u,%zu,%u,%u\n",
           s1, s0, sm, sm2, dst[19], si, sineg, sb, idx, ad, ae);
    return (s1 == 210u && s0 == 0u && sm == 210u && sm2 == 15u &&
            dst[19] == 61u && si == 210u && sineg == 0u && sb == 90u &&
            idx == 2u && ad == 64u && ae == 20u) ? 0 : 1;
}
