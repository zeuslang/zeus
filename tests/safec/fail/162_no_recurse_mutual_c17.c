/* EXPECT: [SC0210] */
#include <safec.h>

static int ping(int n);

_No_recurse static int pong(int n) {
    if (n <= 0) { return 0; }
    return ping(n - 1);
}

static int ping(int n) {
    if (n <= 0) { return 0; }
    return pong(n - 1);
}

int main(void) {
    return pong(3);
}
