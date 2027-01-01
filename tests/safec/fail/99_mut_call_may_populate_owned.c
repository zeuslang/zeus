/* EXPECT: [SC0004] */
#include <stdlib.h>
typedef struct Box {
    int *_Owned _Nullable p;
} Box;
static int box_init(Box *b) {
    int *_Owned _Nullable old = _Take(b->p);
    free(old);
    b->p = malloc(sizeof(int));
    return b->p ? 0 : -1;
}
int bad(void) {
    Box b = {0};
    if (box_init(&b) != 0) { return 1; } /* b.p may own memory after mutable call! */
    free(_Take(b.p));
    return 0;
}
