/* EXPECT: [SC0054] */
/* Moving a _Post()-referenced _Owned parameter via _Take() modifies it and must be rejected. */
#include <safec.h>
#include <stdlib.h>

static int take_param(int *_Owned _Nullable p) _Post(p != 0) {
    int *_Owned _Nullable q = _Take(p);
    free(q);
    return 0;
}

int main(void) {
    int *_Owned _Nullable x = malloc(sizeof(int));
    if (x == NULL) { return 0; }
    return take_param(_Take(x));
}
