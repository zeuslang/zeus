/* EXPECT: [SC0008] */
#include <stdlib.h>
void f(int *_Owned const p) {
    free(_Take(p));
}
