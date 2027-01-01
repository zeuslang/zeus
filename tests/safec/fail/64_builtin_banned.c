/* EXPECT: [SC0107] */
#include <stddef.h>
void bad(int *dst, const int *src) {
    __builtin_memcpy(dst, src, sizeof(int));
}
