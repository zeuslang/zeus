/* EXPECT: [SC0004] */
/* Campaign 13 P0-3: _Inits_on_zero callee leaving _Owned field live on non-zero return must fail [SC0004]. */
#include <safec.h>
#include <stdlib.h>

typedef struct Box {
    int *_Owned _Nullable p;
} Box;

int bad_init(Box *__single _Inits_on_zero b) {
    b->p = malloc(sizeof(int));
    return -1; /* Non-zero error return with b->p still live! */
}
