/* EXPECT: [SC0031] */
/* Direct call subscript whose _Post() upper bound exceeds array length must still fail [SC0031]. */
#include <safec.h>

static int clamp_index(int x, int n) _Pre(n > 0) _Post(0 <= _Result && _Result < n) {
    if (x < 0) { return 0; }
    if (x >= n) { return n - 1; }
    return x;
}

__bounds_proven
static int weak(int i) {
    int a[4] = { 1, 2, 3, 4 };
    return a[clamp_index(i, 5)];
}

int main(void) { return weak(2); }
