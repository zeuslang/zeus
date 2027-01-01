#include <safec.h>
#include <stddef.h>
#include <stdint.h>

int main(void) {
    uint8_t a[16] = {0};
    volatile size_t idx = 6u;
    uint8_t *__counted_by_or_null(4) p = NULL;
    p = a;
    return (int)p[idx];
}
