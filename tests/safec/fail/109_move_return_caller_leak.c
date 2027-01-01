/* EXPECT: [SC0004] */
#include <stdlib.h>

typedef struct Box {
    int *_Owned _Nullable p;
} Box;

static Box make_box(void) {
    Box b = {NULL};
    b.p = (int *)malloc(sizeof(int));
    return b;
}

int main(void) {
    Box b = make_box();
    (void)b;
    /* Leaks b.p on scope exit! */
    return 0;
}
