/* EXPECT: [SC0016] */
#include <stdlib.h>

struct Box { int *_Owned _Nullable inner; };
static void mutate_and_read(struct Box *b, const int *elem) {
    (void)b;
    (void)elem;
}
void f(void) {
    struct Box b = {0};
    b.inner = malloc(sizeof(int));
    if (b.inner) {
        const int *p = b.inner;
        mutate_and_read(&b, p);
        free(_Take(b.inner));
    }
}
