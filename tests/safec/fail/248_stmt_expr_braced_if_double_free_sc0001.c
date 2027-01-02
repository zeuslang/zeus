/* EXPECT: [SC0001] */
#include <safec.h>
#include <stdlib.h>

void bad(int c) {
    int *_Owned _Nullable p = malloc(sizeof(int));
    if (!p) { return; }
    int v = ({
        if (c) {
            free(_Take(p));
        }
        0;
    });
    (void)v;
    free(_Take(p));
}
