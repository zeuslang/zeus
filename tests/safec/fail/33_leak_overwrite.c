/* EXPECT: [SC0003] */
#include <stdlib.h>
void f(void) {
    int *_Owned _Nullable p = malloc(sizeof(int));
    p = malloc(sizeof(int));
    if (p) { free(_Take(p)); }
}
