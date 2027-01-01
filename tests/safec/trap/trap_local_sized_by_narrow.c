#include <safec.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

int main(void) {
    uint8_t a[16] = {0};
    uint8_t src[16] = {1};
    volatile size_t n = 8u;
    void *__sized_by(4) q = a;
    memcpy(q, src, n);
    return (int)a[7];
}
