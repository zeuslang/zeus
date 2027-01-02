/* EXPECT: [SC0020] */
#include <safec.h>
#include <stddef.h>

int bad(int *_Nullable p) {
    return ({
        int v = *p;
        v;
    });
}
