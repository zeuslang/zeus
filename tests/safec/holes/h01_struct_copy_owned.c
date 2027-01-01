/* EXPECT: [SC0006] */
#include <stdlib.h>
typedef struct Box { int *_Owned _Nullable p; } Box;
int bad(void) {
    Box a = {0};
    a.p = malloc(sizeof(int));
    Box b = a; /* struct-by-value copy duplicates _Owned pointer! */
    free(_Take(a.p));
    free(_Take(b.p));
    return 0;
}
