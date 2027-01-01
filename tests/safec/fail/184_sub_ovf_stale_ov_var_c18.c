/* EXPECT: [SC0031] */
/* Campaign 18 M1 (Bug #4 soundness): mutating lo between ov = __builtin_sub_overflow and if (ov) invalidates ov. */
#include <safec.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

__bounds_proven
int bad_stale_ov_var(const uint8_t *__counted_by(cap) buf, size_t cap, size_t hi, size_t lo) {
    size_t span = 0u;
    bool ov = __builtin_sub_overflow(hi, lo, &span);
    lo = cap;
    if (ov || hi > cap) {
        return -1;
    }
    int acc = 0;
    for (size_t i = 0u; i < span; i++) {
        acc += (int)buf[lo + i];
    }
    return acc;
}
