#include <safec.h>
#include <stddef.h>
#include <stdint.h>

__attribute__((noinline))
static uint8_t read_slice(const uint8_t *__counted_by(n) p, size_t n, size_t i) {
    if (n < 4u) { return 0u; }
    _Slice(const uint8_t, s, p, 2u, 2u);
    return s[i];
}

int main(void) {
    uint8_t a[23] = {0};
    volatile size_t i = 4u;
    return (int)read_slice(a, 23u, i);
}
