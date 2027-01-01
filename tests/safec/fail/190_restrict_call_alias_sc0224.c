/* EXPECT: [SC0224] */
#include <stddef.h>

static void copy_int(int *restrict dst, const int *restrict src, size_t n) {
    for (size_t i = 0u; i < n; i++) { dst[i] = src[i]; }
}

void bad(int *a) {
    copy_int(a, a, 4u);
}
