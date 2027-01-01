/* EXPECT: [SC0029] */
#include <stdatomic.h>
int f(_Atomic int *a) {
    int *p = (int *)a;
    return *p;
}
