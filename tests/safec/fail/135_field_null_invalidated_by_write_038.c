/* EXPECT: [SC0020] */
/* ZEUS-038: aliasing write to s->ptr must invalidate prior struct-field null refinement. */
#include <stddef.h>
typedef struct Node { int *_Nullable ptr; } Node;
int bad_deref(Node *__single s, int *_Nullable maybe_null) {
    if (s->ptr != NULL) {
        s->ptr = maybe_null;
        return *s->ptr;
    }
    return 0;
}
