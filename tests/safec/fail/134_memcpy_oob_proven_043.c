/* EXPECT: [SC0031] */
/* ZEUS-043: unproved memcpy length inside __bounds_proven must be rejected with [SC0031]. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
void bad_copy(uint8_t *__counted_by(cap) dst, const uint8_t *__counted_by(cap) src,
              size_t cap, size_t n) __bounds_proven {
    memcpy(dst, src, n);
}
