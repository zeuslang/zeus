/* EXPECT: [SC0201] */
#include <safec.h>

/* Transitive soundness: lying _Pure callee must NOT fool _Pure caller! */
_Pure static int lying_callee(int *__single p) {
    *p += 1;
    return *p;
}

_Pure static int caller_of_liar(int *__single p) {
    return lying_callee(p);
}

int main(void) {
    int x = 0;
    return caller_of_liar(&x);
}
