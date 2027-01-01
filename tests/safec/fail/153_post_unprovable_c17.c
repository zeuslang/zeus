/* EXPECT: [SC0202] */
#include <safec.h>

_Pre(n > 0)
_Post(_Result >= 0 && _Result < n)
static int bad_clamp(int x, int n) {
    if (x < 0) { return 0; }
    if (x > n) { return n; } /* BUG: returns n, violating _Result < n */
    return x;
}

int main(void) {
    return bad_clamp(10, 5);
}
