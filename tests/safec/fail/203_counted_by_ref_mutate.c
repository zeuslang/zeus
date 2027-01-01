/* EXPECT: [SC0033] */
#include <safec.h>
#include <stddef.h>

struct Buf {
    size_t n;
    int *__counted_by(n) data;
};

void bad_mutate_count(struct Buf *b) {
    *__builtin_counted_by_ref(b->data) = 99u;
}
