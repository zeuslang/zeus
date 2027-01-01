/* EXPECT: [SC0003] */
#include <stdlib.h>
int f(void) {
    int *_Owned _Nullable p = malloc(sizeof(int));
    if (!p) { return 0; }
    return *p;
}
