/* EXPECT: [SC0001] */
#include <stdlib.h>
int f(void) {
    int *_Owned _Nullable p = malloc(4u * sizeof(int));
    if (!p) { return 0; }
    int *_Owned _Nullable q = realloc(p, 8u * sizeof(int));
    if (q) {
        int r = *p;
        free(_Take(q));
        return r;
    }
    free(_Take(p));
    return 0;
}
