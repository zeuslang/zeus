/* EXPECT: [SC0001] */
/* C10.2 negative: aliasing two params where param 2 frees must still kill borrow of param 1 */
#include <stddef.h>
#include <stdlib.h>

typedef struct Holder {
    int *_Owned _Nullable data;
    int count;
} Holder;

static int touch_both(Holder *ro, Holder *mut) {
    int v = ro->count;
    int *_Owned _Nullable old = _Take(mut->data);
    if (old != NULL) { free(old); }
    return v;
}

int bad(void) {
    Holder h = { NULL, 1 };
    int *_Owned _Nullable d = (int *_Owned _Nullable)malloc(sizeof(int));
    if (d == NULL) { return 0; }
    *d = 12;
    h.data = _Take(d);
    if (h.data != NULL) {
        const int *bp = h.data;
        (void)touch_both(&h, &h);
        return *bp; /* UAF via aliased second param! */
    }
    return 0;
}
