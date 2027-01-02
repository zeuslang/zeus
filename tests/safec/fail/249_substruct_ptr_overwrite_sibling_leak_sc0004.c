/* EXPECT: [SC0004] */
#include <safec.h>
#include <stdlib.h>

typedef struct Sub {
    int *_Owned _Nullable p;
} Sub;

typedef struct Outer {
    Sub sub;
    int *_Owned _Nullable other;
} Outer;

void bad(void) {
    Outer o = {0};
    o.sub.p = malloc(sizeof(int));
    o.other = malloc(sizeof(int));
    Sub *sp = &o.sub;
    *sp = (Sub){0};
    free(_Take(o.other));
}
