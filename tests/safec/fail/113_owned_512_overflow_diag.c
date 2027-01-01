/* EXPECT: [SC0004] */
/* ZEUS-037 / C10.2: Direct scalar _Owned field past the 65536 per-aggregate sanity cap reports
 * the tracking limit clearly instead of "overwriting dynamically indexed _Owned element". */
#include <stddef.h>
#include <stdlib.h>

struct HugeOwned {
    int *_Owned _Nullable buckets[65536];
    int *_Owned _Nullable tail;
};

void set_tail(struct HugeOwned *__single c, int *_Owned _Nullable p) {
    int *_Owned _Nullable old = _Take(c->tail);
    if (old != NULL) { free(old); }
    c->tail = _Take(p);
}
