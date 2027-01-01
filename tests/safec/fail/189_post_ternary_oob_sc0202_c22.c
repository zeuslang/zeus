/* EXPECT: [SC0202] */
/* Campaign 22 soundness test (C19-2): off-by-one ternary return (`n` instead of `n - 1`)
 * violates `_Post(_Result < n)` and MUST still fail [SC0202]. */
#include <safec.h>

_Pre(n > 0)
_Post(_Result >= 0 && _Result < n)
static int bad_clamp_ternary(int x, int n) {
    return (x < 0) ? 0 : (x >= n ? n : x);
}

int main(void) {
    return bad_clamp_ternary(9, 4);
}
