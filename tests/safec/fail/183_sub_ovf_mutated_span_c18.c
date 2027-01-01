/* EXPECT: [SC0031] */
/* Campaign 18 M1 (Bug #4 soundness): mutating span after __builtin_sub_overflow invalidates span == hi - lo. */
#include <safec.h>
#include <stddef.h>
#include <stdint.h>

__bounds_proven
int bad_mutated_span(const uint8_t *__counted_by(cap) buf, size_t cap, size_t hi, size_t lo) {
    size_t span = 0u;
    if (__builtin_sub_overflow(hi, lo, &span) || hi > cap) {
        return -1;
    }
    span = hi;
    int acc = 0;
    for (size_t i = 0u; i < span; i++) {
        acc += (int)buf[lo + i];
    }
    return acc;
}
