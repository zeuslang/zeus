/* EXPECT: [SC0205] */
#include <safec.h>

static int mutates_in(int *__single _In p) {
    *p = 7;
    return *p;
}

int main(void) {
    int x = 1;
    return mutates_in(&x);
}
