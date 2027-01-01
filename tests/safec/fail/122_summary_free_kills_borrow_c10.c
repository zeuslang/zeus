/* EXPECT: [SC0001] */
/* C10.2 negative: intra-TU helper that frees h->data must still kill live borrows */
#include <stddef.h>
#include <stdlib.h>

typedef struct Holder {
    int *_Owned _Nullable data;
    int count;
} Holder;

static void clear_data(Holder *h) {
    int *_Owned _Nullable old = _Take(h->data);
    if (old != NULL) { free(old); }
}

int bad(void) {
    Holder h = { NULL, 0 };
    int *_Owned _Nullable d = (int *_Owned _Nullable)malloc(sizeof(int));
    if (d == NULL) { return 0; }
    *d = 9;
    h.data = _Take(d);
    if (h.data != NULL) {
        const int *bp = h.data;
        clear_data(&h);
        return *bp; /* UAF! */
    }
    return 0;
}
