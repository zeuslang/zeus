/* EXPECT: [SC0029] */
#include <stdatomic.h>
int bad(_Atomic int *ap) {
    int *raw = (int *)ap;
    return *raw;
}
