/* EXPECT: [SC0201] */
#include <safec.h>

_Pure int bad_pure_mut(int *__single p) {
    *p = 42;
    return *p;
}

int main(void) {
    int x = 1;
    return bad_pure_mut(&x);
}
