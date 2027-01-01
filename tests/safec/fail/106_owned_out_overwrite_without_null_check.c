/* EXPECT: [SC0003] */
/* ZEUS-027 soundness: *out = _Take(p) without checking *out == NULL must still fail */
#include <stdlib.h>

typedef struct ObjOut {
    int *_Owned _Nullable inner;
} ObjOut;

int make_bad_out(ObjOut *_Owned _Nullable *__single out) {
    ObjOut *_Owned _Nullable p = (ObjOut *)calloc(1u, sizeof(ObjOut));
    if (!p) { return -1; }
    *out = _Take(p);
    return 0;
}
