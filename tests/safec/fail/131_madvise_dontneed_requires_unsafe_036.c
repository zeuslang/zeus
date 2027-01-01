/* EXPECT: [SC0158] */
/* ZEUS-036: destructive madvise(MADV_DONTNEED=4) outside __unsafe must be rejected with [SC0158]. */
#include <stddef.h>
int madvise(void *addr, size_t len, int advice);
int bad_madvise(void *__single p, size_t n) {
    return madvise(p, n, 4);
}
