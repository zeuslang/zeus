#include <safec.h>
#include <stddef.h>
#include <stdint.h>

__attribute__((noinline))
static uint8_t reassign_oob(uint8_t *__counted_by(n) a, size_t n,
                            uint8_t *__counted_by(m) b, size_t m, size_t off) {
    (void)n;
    (void)m;
    uint8_t *__counted_by(4) p = a;
    p = b + off;
    return p[0];
}

int main(void) {
    uint8_t a[16] = {0};
    uint8_t b[16] = {0};
    volatile size_t off = 14u;
    return (int)reassign_oob(a, 16u, b, 16u, off);
}
