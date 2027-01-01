/* EXPECT: [SC0001] */
#include <safec.h>
#include <stddef.h>
#include <stdlib.h>

typedef struct Slice {
    const char *ptr;
    size_t len;
} Slice;

static const char *slice_ptr(const Slice *s _Lifetime_bound) {
    return s->ptr;
}

char bad_uaf(void) {
    Slice *_Owned _Nullable s = (Slice *)calloc(1u, sizeof(Slice));
    if (s == NULL) { return 0; }
    s->ptr = "abc";
    s->len = 3u;
    const char *p = slice_ptr(s);
    free(_Take(s));
    return p[0];
}
