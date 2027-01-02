/* EXPECT: [SC0054] */
/* Mutating a field of a by-value struct parameter referenced in _Post() must be rejected. */
#include <safec.h>

struct S { int n; };

static int sneaky(struct S s) _Post(_Result >= 0 && _Result < s.n) {
    s.n = 1000;
    return 500;
}

int main(void) {
    struct S small = { 2 };
    return sneaky(small);
}
