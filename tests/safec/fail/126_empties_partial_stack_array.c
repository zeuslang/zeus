/* EXPECT: SC0004 */
#include <stddef.h>
#include <stdlib.h>
#include <safec.h>

typedef struct { int *_Owned _Nullable p; } VtSlot;

static void clear_slots(VtSlot *_Empties __counted_by(n) slots, size_t n) {
    for (size_t i = 0u; i < n; i++) {
        int *_Owned _Nullable x = _Take(slots[i].p);
        if (x != NULL) { free(x); }
    }
}

void partial_clear_leaks(void) {
    VtSlot staged[4] = { { NULL }, { NULL }, { NULL }, { NULL } };
    staged[3].p = (int *_Owned _Nullable)malloc(sizeof(int));
    clear_slots(staged, 2u); /* must fail [SC0004]: only clears 2 of 4 slots! */
}
