/* EXPECT: [SC0001] */
#include <stdlib.h>
int bad(int n) {
    int *_Owned _Nullable p = malloc(sizeof(int));
    if (!p) return 0;
    *p = 7;
    int *b = p;
    int acc = 0;
    for (int i = 0; i < n; i++) {
        acc += *b; /* UAF on iteration 2 after p was freed/replaced! */
        free(_Take(p));
        p = malloc(sizeof(int));
        if (!p) return acc;
        *p = i;
    }
    free(_Take(p));
    return acc;
}
