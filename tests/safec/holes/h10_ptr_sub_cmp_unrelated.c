/* EXPECT: [SC0112] */
#include <stddef.h>
ptrdiff_t bad(void) {
    int a[4] = {1, 2, 3, 4};
    int b[4] = {5, 6, 7, 8};
    return &a[1] - &b[0];
}
