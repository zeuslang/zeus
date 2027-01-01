/* EXPECT: same struct */
#include <safec.h>

struct Parent {
    int *end;
    struct Child {
        int *__ended_by(end) items;
    } child;
};

int use_child(struct Child *c) {
    return c->items[0];
}
