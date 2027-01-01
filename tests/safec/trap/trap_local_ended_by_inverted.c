#include <safec.h>
#include <stddef.h>
#include <stdint.h>

__attribute__((noinline))
static uint8_t init_inverted_end(uint8_t *__counted_by(n) p, size_t n, size_t start, size_t stop) {
    (void)n;
    uint8_t *end = p + stop;
    uint8_t *__ended_by(end) r = p + start;
    return r[0];
}

int main(void) {
    uint8_t a[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    volatile size_t start = 4u;
    volatile size_t stop = 2u;
    return (int)init_inverted_end(a, 8u, start, stop);
}
