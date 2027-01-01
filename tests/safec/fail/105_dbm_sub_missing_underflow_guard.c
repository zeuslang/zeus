/* EXPECT: [SC0031] */
/* ZEUS-023 soundness: 4u > len - off WITHOUT off > len can underflow size_t */
#include <stddef.h>
#include <stdint.h>

__bounds_proven
uint32_t rd_bad(const uint8_t *__counted_by(len) b, size_t len, size_t off) {
    if (4u > len - off) { return 0u; }
    return (uint32_t)b[off];
}
