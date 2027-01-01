/* EXPECT: [SC0003] */
/* ZEUS-040: storing realloc(s->buf, n) directly back into s->buf leaks on OOM. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
typedef struct Box {
    uint8_t *_Owned _Nullable buf;
} Box;
void bad_grow(Box *__single b, size_t n) {
    b->buf = realloc(b->buf, n);
}
