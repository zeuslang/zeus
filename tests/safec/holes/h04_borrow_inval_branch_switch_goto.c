/* EXPECT: [SC0001] */
#include <stdlib.h>
int bad(int k) {
    int *_Owned _Nullable p = malloc(sizeof(int));
    if (!p) return 0;
    *p = 10;
    switch (k) {
        case 1:
            free(_Take(p));
            goto done;
        default:
            break;
    }
done:
    return *p; /* UAF on path from case 1! */
}
