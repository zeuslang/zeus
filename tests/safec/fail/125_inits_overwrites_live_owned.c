/* EXPECT: SC0004 */
#include <stddef.h>
#include <stdlib.h>
#include <safec.h>

typedef struct { int *_Owned _Nullable buf; } OwnedBox;

static void box_init(OwnedBox *_Inits __single b) {
    b->buf = (int *_Owned _Nullable)calloc(1u, sizeof(int));
}

static void box_free(OwnedBox *_Empties __single b) {
    int *_Owned _Nullable p = _Take(b->buf);
    if (p != NULL) { free(p); }
}

void leak_on_double_init(void) {
    OwnedBox b;
    box_init(&b);
    box_init(&b); /* must fail [SC0004]: b already has live _Owned field! */
    box_free(&b);
}
