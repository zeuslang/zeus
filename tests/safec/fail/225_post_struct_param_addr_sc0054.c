/* EXPECT: [SC0054] */
/* Taking the address of a field inside a by-value struct param referenced in _Post() must fail. */
#include <safec.h>

struct S { int n; };

static void overwrite_int(int *p) { *p = 1000; }

static int sneaky_addr(struct S s) _Post(_Result >= 0 && _Result < s.n) {
    overwrite_int(&s.n);
    return 500;
}

int main(void) {
    struct S small = { 2 };
    return sneaky_addr(small);
}
