/* EXPECT: [SC0016] */
#include <stdlib.h>

typedef struct SubA {
    int *_Owned _Nullable p;
} SubA;

typedef struct Outer {
    SubA a;
    int x;
} Outer;

static void touch_sub(SubA *a, const int *_Nullable p) {
    if (a->p != NULL && p != NULL) {
        *a->p += *p;
    }
}

int main(void) {
    Outer o = {{NULL}, 0};
    o.a.p = (int *)malloc(sizeof(int));
    if (o.a.p != NULL) {
        *o.a.p = 1;
        /* Overlapping: &o.a and o.a.p alias the same sub-field slice! */
        touch_sub(&o.a, o.a.p);
    }
    free(_Take(o.a.p));
    return 0;
}
