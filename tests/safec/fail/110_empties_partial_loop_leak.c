/* EXPECT: [SC0004] */
#include <stddef.h>
#include <stdlib.h>

typedef struct Table16 {
    int *_Owned _Nullable items[16];
} Table16;

static void destroy_partial(Table16 *_Empties t) {
    /* Only frees 8 of 16 elements: must still fail [SC0004]! */
    for (size_t i = 0u; i < 8u; i++) {
        free(_Take(t->items[i]));
    }
}

int main(void) {
    Table16 t = {{NULL}};
    destroy_partial(&t);
    return 0;
}
