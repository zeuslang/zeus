#include <safec.h>
#include <stddef.h>
#include <stdint.h>

int main(void) {
    uint8_t a[16] = {0};
    uint8_t b[16] = {0};
    volatile size_t idx = 5u;
    uint8_t *__counted_by(4) p = a;
    p = b + 2;
    return (int)p[idx];
}
