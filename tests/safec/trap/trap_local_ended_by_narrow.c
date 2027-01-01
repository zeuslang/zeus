#include <safec.h>
#include <stddef.h>
#include <stdint.h>

int main(void) {
    uint8_t a[16] = {0};
    volatile size_t idx = 8u;
    uint8_t *end = a + 4;
    uint8_t *__ended_by(end) r = a;
    return (int)r[idx];
}
