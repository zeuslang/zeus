#include <safec.h>
#include <stddef.h>
#include <stdint.h>

__attribute__((noinline))
static uint8_t init_too_wide(uint8_t *__counted_by(n) p, size_t n, size_t req) {
    (void)n;
    uint8_t *__counted_by(req) wider = p;
    return wider[0];
}

int main(void) {
    uint8_t a[4] = {1, 2, 3, 4};
    volatile size_t req = 8u;
    return (int)init_too_wide(a, 4u, req);
}
