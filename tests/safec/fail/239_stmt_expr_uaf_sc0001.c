/* EXPECT: [SC0001] */
#include <stdlib.h>
int bad(void) {
    int *_Owned _Nullable p = malloc(sizeof(int));
    if (!p) { return 0; }
    *p = 7;
    (void)({ free(_Take(p)); 0; });
    int v = *p;
    free(_Take(p));
    return v;
}
