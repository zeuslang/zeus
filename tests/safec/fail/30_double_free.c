/* EXPECT: [SC0001] */
#include <stdlib.h>
void f(void) {
    int *_Owned _Nullable p = malloc(sizeof(int));
    if (!p) { return; }
    free(p);
    free(p);
}
