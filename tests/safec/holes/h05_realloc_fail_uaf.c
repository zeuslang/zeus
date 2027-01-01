/* EXPECT: [SC0001] */
#include <stdlib.h>
int bad(void) {
    int *_Owned _Nullable p = malloc(sizeof(int) * 4);
    if (!p) return 0;
    int *_Owned _Nullable q = realloc(p, sizeof(int) * 8);
    if (q) {
        int x = *p; /* UAF: old pointer p is dead when realloc succeeded! */
        free(_Take(q));
        return x;
    }
    free(_Take(p));
    return 0;
}
