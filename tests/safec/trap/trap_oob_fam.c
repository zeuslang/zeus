#include <stdlib.h>

struct Flex {
    int len;
    int data[] __counted_by(len);
};

static struct Flex *_Owned _Nullable flex_new(int n) {
    struct Flex *_Owned _Nullable f = NULL;
    __unsafe {
        f = (struct Flex *)malloc(sizeof(struct Flex) + (size_t)n * sizeof(int));
        if (f) { f->len = n; }
    }
    return _Take(f);
}

int main(void) {
    struct Flex *_Owned _Nullable f = flex_new(2);
    if (!f) { return 0; }
    volatile int idx = 2;
    int r = f->data[idx];
    free(_Take(f));
    return r;
}
