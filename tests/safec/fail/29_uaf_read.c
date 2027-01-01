/* EXPECT: [SC0001] */
#include <stdlib.h>
int f(void) {
    int *_Owned _Nullable p = malloc(sizeof(int));
    if (!p) { return 0; }
    *p = 7;
    free(_Take(p));
    return *p;
}
