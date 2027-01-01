/* EXPECT: [SC0020] */
#include <stddef.h>
static void maybe_null(int *_Nullable *pp) { *pp = NULL; }
int f(int *_Nullable p) {
    if (!p) { return 0; }
    maybe_null(&p);
    return *p;
}
