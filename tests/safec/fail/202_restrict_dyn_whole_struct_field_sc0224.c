/* EXPECT: [SC0224] */
#include <stddef.h>

typedef struct Lane {
    int cv;
    int lock;
} Lane;

typedef struct Waiter {
    Lane lanes[4];
} Waiter;

static void whole_and_field(Lane *restrict whole, int *restrict field) {
    whole->lock += 1;
    *field += 2;
}

void bad_dyn_whole_vs_field(Waiter *w, size_t idx) {
    if (idx >= 4u) { idx = 0u; }
    Lane *lane = &w->lanes[idx];
    whole_and_field(lane, &lane->lock);
}
