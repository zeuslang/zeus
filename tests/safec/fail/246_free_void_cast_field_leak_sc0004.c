/* EXPECT: [SC0004] */
#include <stdlib.h>
struct S { int *_Owned _Nullable p; };
void bad(void) {
    struct S *_Owned _Nullable s = malloc(sizeof(struct S));
    if (!s) { return; }
    s->p = malloc(sizeof(int));
    free((void *)_Take(s));
}
