/* EXPECT: SC0016 */
#include <stddef.h>
#include <safec.h>

typedef struct { int *_Owned _Nullable p; int v; } RtState;
typedef struct { RtState *__single rt; } ThreadArg;

static void mutate_two(RtState *__single a, RtState *__single b) {
    a->v += 1;
    b->v += 2;
}

void alias_same_field(ThreadArg *__single _Nullable arg) {
    RtState *__single _Nullable r1 = NULL;
    RtState *__single _Nullable r2 = NULL;
    if (arg != NULL) {
        r1 = arg->rt;
        r2 = arg->rt;
    }
    if (r1 != NULL && r2 != NULL) {
        mutate_two(r1, r2); /* must still fail [SC0016]: same struct field! */
    }
}
