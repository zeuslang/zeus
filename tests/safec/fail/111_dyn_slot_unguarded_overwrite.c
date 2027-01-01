/* EXPECT: [SC0004] */
#include <stddef.h>
#include <stdlib.h>

typedef struct Slot {
    int *_Owned _Nullable p;
} Slot;

typedef struct Table {
    Slot slots[8];
} Table;

void bad_overwrite(Table *t, size_t idx) {
    if (idx >= 7u) { return; }
    int *_Owned _Nullable np = (int *)malloc(sizeof(int));
    if (np == NULL) { return; }
    if (t->slots[idx].p != NULL) {
        free(_Take(t->slots[idx].p));
    }
    /* Mutating idx invalidates the proven-empty slot fact! */
    idx++;
    t->slots[idx].p = _Take(np);
}
