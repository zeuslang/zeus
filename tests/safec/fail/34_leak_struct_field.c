/* EXPECT: [SC0004] */
#include <stdlib.h>
struct Box { int *_Owned _Nullable inner; };
void f(void) {
    struct Box *_Owned _Nullable b = malloc(sizeof(struct Box));
    if (!b) { return; }
    b->inner = malloc(sizeof(int));
    free(_Take(b));
}
