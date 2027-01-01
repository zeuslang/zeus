/* EXPECT: [SC0203] */
#include <safec.h>

_Nodiscard static int must_check(int x) {
    return x + 1;
}

int main(void) {
    must_check(5); /* Discarded _Nodiscard result */
    return 0;
}
