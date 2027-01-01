/* EXPECT: [SC0004] */
/* Campaign 16 M1: Soundness check — forgetting destroy on == 0 branch of inline _Inits_on_zero MUST still fail [SC0004]. */
#include <safec.h>
#include <stdlib.h>

typedef struct ScBox {
    int *_Owned _Nullable data;
    int cap;
} ScBox;

static int sc_box_init(ScBox *__single _Inits_on_zero r) {
    r->data = malloc(sizeof(int));
    if (r->data == NULL) { r->cap = 0; return -1; }
    r->cap = 1;
    return 0;
}

int bad(void) {
    ScBox b = { NULL, 0 };
    if (sc_box_init(&b) == 0) {
        return b.cap; /* LEAK: b.data not destroyed on == 0 success branch! */
    }
    return 0;
}
