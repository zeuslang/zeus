/* EXPECT: [SC0158] */
/* ZEUS-036: munmap() outside __unsafe must be rejected with [SC0158]. */
#include <stddef.h>
int munmap(void *addr, size_t len);
int bad_unmap(void *__single p, size_t n) {
    return munmap(p, n);
}
