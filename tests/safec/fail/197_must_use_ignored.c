/* EXPECT: [SC0203] */
#include <safec.h>

_Must_use static int check_rc(int x) {
    return x + 1;
}

int main(void) {
    check_rc(5); /* Discarded _Must_use result */
    return 0;
}
