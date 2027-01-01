/* EXPECT: [SC0203] */
#include <safec.h>

_Must_use static int check_a(int x) {
    return x + 1;
}

_Must_use static int check_b(int x) {
    return x + 2;
}

int main(void) {
    int flag = 1;
    flag ? check_a(1) : check_b(2); /* Discarded ternary _Must_use results */
    return 0;
}
