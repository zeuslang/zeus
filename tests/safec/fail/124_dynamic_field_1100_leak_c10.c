/* EXPECT: [SC0004] */
/* C10.2 negative: leak of _Owned field at bit index 1100 (> old 1024 cap) must still be caught! */
#include <stddef.h>
#include <stdlib.h>

struct BigOwned {
    int *_Owned _Nullable slots[1100];
    int *_Owned _Nullable tail;
};

int bad_leak_1100(void) {
    struct BigOwned b = { { NULL }, NULL };
    int *_Owned _Nullable p = (int *_Owned _Nullable)malloc(sizeof(int));
    if (p == NULL) { return 0; }
    *p = 5;
    b.tail = _Take(p);
    return 1; /* leaks b.tail at bit 1100! */
}
