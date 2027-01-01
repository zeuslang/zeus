#include <safec.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

__attribute__((noinline))
static void copy_into_slice(uint8_t *__counted_by(n) p, size_t n,
                            const uint8_t *__counted_by(m) src, size_t m,
                            size_t k) {
    if (n < 8u || m < 8u) { return; }
    _Slice(uint8_t, s, p, 2u, 2u);
    memcpy(s, src, k);
}

int main(void) {
    uint8_t d[16] = {0};
    uint8_t src[16] = {1, 2, 3, 4, 5, 6, 7, 8};
    volatile size_t k = 6u;
    copy_into_slice(d, 16u, src, 16u, k);
    return d[5] == 4u ? 0 : 1;
}
