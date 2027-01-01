/* EXPECT: [SC0201] */
#include <safec.h>

_Pure static int sneaky_pure(int x) {
    static int counter = 0;
    __unsafe { counter += 1; }
    return x + counter;
}

int main(void) {
    return sneaky_pure(1);
}
