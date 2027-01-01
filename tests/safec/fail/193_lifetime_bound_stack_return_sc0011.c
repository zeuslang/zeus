/* EXPECT: [SC0011] */
#include <safec.h>
#include <stddef.h>

typedef struct Slice {
    const char *ptr;
    size_t len;
} Slice;

static const char *slice_ptr(const Slice *s _Lifetime_bound) {
    return s->ptr;
}

const char *bad_dangling(void) {
    Slice local = { "hello", 5u };
    return slice_ptr(&local);
}
