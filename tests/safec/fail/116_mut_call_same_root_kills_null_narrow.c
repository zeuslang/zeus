/* EXPECT: [SC0020] */
/* ZEUS-038 soundness: Passing `t` mutably to a helper MUST still invalidate `t->items != NULL`! */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

struct Table {
    uint32_t *_Owned __counted_by_or_null(len) _Nullable items;
    size_t len;
};

static void clear_table(struct Table *__single t) {
    if (t->items != NULL) {
        free(_Take(t->items));
        t->len = 0u;
    }
}

uint32_t bad_after_mut(struct Table *__single t) {
    if (t->items != NULL && t->len > 0u) {
        clear_table(t);
        return t->items[0];
    }
    return 0u;
}
