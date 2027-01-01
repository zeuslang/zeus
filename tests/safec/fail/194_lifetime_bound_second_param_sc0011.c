/* EXPECT: [SC0011] */
#include <safec.h>
#include <stddef.h>

typedef struct Slice {
    const char *ptr;
    size_t len;
} Slice;

static const char *pick_second(const char *tag, const Slice *s _Lifetime_bound) {
    (void)tag;
    return s->ptr;
}

const char *bad_second_param(void) {
    Slice local = { "world", 5u };
    return pick_second("static_tag", &local);
}
