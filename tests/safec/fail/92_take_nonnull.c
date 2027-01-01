/* EXPECT: [SC0023] */
#include <stdlib.h>
void bad(int *_Owned p) {
    free(_Take(p)); /* _Take leaves NULL behind; p is _Nonnull! */
}
