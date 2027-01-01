#include <safec.h>
#include <stddef.h>
#include <stdint.h>

int main(void) {
    uint8_t a[16] = {0};
    volatile size_t idx = 8u;
    uint8_t *__counted_by(4) p = a;
    return (int)p[idx];
}
