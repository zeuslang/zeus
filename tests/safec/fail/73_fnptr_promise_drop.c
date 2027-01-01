/* EXPECT: [SC0130] */
#include <stdlib.h>
static int *_Owned _Nullable make_one(void) { return malloc(sizeof(int)); }
int bad(void) {
    int *(*fp)(void) = make_one;
    int *p = fp();
    return *p;
}
