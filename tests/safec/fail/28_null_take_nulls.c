/* EXPECT: [SC0020] */
#include <stdlib.h>
int f(void) {
    int *_Owned _Nullable p = malloc(sizeof(int));
    if (!p) { return 0; }
    int *_Owned q = _Take(p);
    int r = *p;
    free(_Take(q));
    return r;
}
