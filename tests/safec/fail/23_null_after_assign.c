/* EXPECT: [SC0020] */
#include <stddef.h>
int f(int *_Nullable p) {
    if (!p) { return 0; }
    p = NULL;
    return *p;
}
