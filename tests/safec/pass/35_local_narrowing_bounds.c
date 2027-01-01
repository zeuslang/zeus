/* Regression test: Safe C local bounded pointer narrowing, clamping,
 * _or_null NULL handling, reassignment narrowing, and coupled _Set() updates.
 */
#include <safec.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

__attribute__((noinline))
static uint32_t test_valid_slice(const uint8_t *__counted_by(n) p, size_t n) {
    if (n < 8u) { return 0u; }
    _Slice(const uint8_t, s, p, 2u, 4u);
    uint32_t sum = 0u;
    for (size_t i = 0u; i < 4u; i++) {
        sum += s[i];
    }
    /* Empty slice at one-past-the-end is valid as long as it is not dereferenced. */
    _Slice(const uint8_t, empty_end, p, n, 0u);
    if (empty_end == p + n) {
        sum += 1u;
    }
    return sum;
}

__attribute__((noinline))
static uint32_t test_valid_local_narrowing(void) {
    uint8_t a[16];
    uint8_t b[16];
    uint8_t src[8] = { 10u, 20u, 30u, 40u, 50u, 60u, 70u, 80u };
    for (size_t i = 0u; i < 16u; i++) {
        a[i] = (uint8_t)(i + 1u);
        b[i] = (uint8_t)(100u + i);
    }

    uint32_t acc = 0u;

    /* Local __counted_by narrowing + reassignment narrowing */
    uint8_t *__counted_by(4) p = a;
    acc += p[0] + p[3];
    p = b + 2;
    acc += p[0] + p[3];

    /* Local __sized_by narrowing + in-bounds memcpy */
    void *__sized_by(4) q = a + 4;
    memcpy(q, src, 4u);
    acc += a[4] + a[7];

    /* Local __ended_by narrowing + reassignment */
    uint8_t *end_a = a + 6;
    uint8_t *__ended_by(end_a) r = a + 2;
    acc += r[0] + r[3];

    /* _or_null initialized to NULL, reassigned to non-NULL, then back to NULL */
    size_t k = 4u;
    uint8_t *__counted_by_or_null(k) opt_c = NULL;
    if (opt_c == NULL) { acc += 3u; }
    opt_c = b + 4;
    if (opt_c != NULL) { acc += opt_c[0] + opt_c[3]; }
    opt_c = NULL;
    if (opt_c == NULL) { acc += 5u; }

    void *__sized_by_or_null(4) opt_s = NULL;
    if (opt_s == NULL) { acc += 7u; }
    opt_s = b + 8;
    if (opt_s != NULL) {
        memcpy(opt_s, src, 4u);
        acc += b[8] + b[11];
    }

    uint8_t *_Nullable __ended_by(end_a) opt_e = NULL;
    if (opt_e == NULL) { acc += 11u; }
    opt_e = a + 2;
    if (opt_e != NULL) { acc += opt_e[0]; }

    /* Coupled _Set(ptr, cnt, new_ptr, new_cnt) shrinking and growing (non-null) */
    size_t cnt = 4u;
    uint8_t *__counted_by(cnt) cp = a;
    acc += cp[3];
    _Set(cp, cnt, a + 1, 3u);
    acc += cp[0] + cp[2];
    _Set(cp, cnt, b, 10u);
    acc += cp[0] + cp[9];

    /* Coupled _Set on __counted_by_or_null clearing to NULL */
    size_t ocnt = 4u;
    uint8_t *__counted_by_or_null(ocnt) ocp = a;
    if (ocp != NULL) { acc += ocp[0]; }
    _Set(ocp, ocnt, NULL, 0u);
    if (ocp == NULL && ocnt == 0u) { acc += 13u; }

    return acc;
}

int main(void) {
    uint8_t buf[16];
    for (size_t i = 0u; i < 16u; i++) {
        buf[i] = (uint8_t)(i + 1u);
    }
    uint32_t r1 = test_valid_slice(buf, 16u);
    uint32_t r2 = test_valid_local_narrowing();
    printf("narrow=%u,%u\n", r1, r2);
    return 0;
}
