/* EXPECT: [SC0035] */
/* ZEUS-043: unproved a - b inside _Slice must still be rejected with [SC0035]. */
#include <stddef.h>
#include <stdint.h>
uint8_t bad_slice(const uint8_t *__counted_by(cap) buf, size_t cap, size_t off) {
    _Slice(const uint8_t, tail, buf, off, cap - off);
    return tail[0];
}
