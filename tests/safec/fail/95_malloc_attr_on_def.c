/* EXPECT: [SC0047] */
#include <stdlib.h>
__attribute__((malloc))
void *_Owned _Nullable bad_alloc(size_t n) {
    return calloc(1u, n);
}
