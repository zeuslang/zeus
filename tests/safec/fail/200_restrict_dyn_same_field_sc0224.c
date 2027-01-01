/* EXPECT: [SC0224] */
#include <stddef.h>

typedef struct Lane {
    int cv;
    int lock;
} Lane;

typedef struct Waiter {
    Lane lanes[4];
} Waiter;

static void pair_mut(int *restrict x, int *restrict y) {
    *x += 1;
    *y += 2;
}

void bad_dyn_same_field(Waiter *w, size_t idx) {
    if (idx >= 4u) { idx = 0u; }
    Lane *lane = &w->lanes[idx];
    pair_mut(&lane->cv, &lane->cv);
}
