/* EXPECT: [SC0001] */
#include <stdlib.h>
#include <stdint.h>
typedef struct Inner { int *_Owned _Nullable data; } Inner;
typedef struct Outer { uint64_t pad; Inner *_Owned _Nullable in; } Outer;
static Inner *_Nullable get_in(Outer *o) { return o->in; }
int bad(Outer *o) {
    Inner *_Nullable in = get_in(o);
    if (!in || !in->data) { return 0; }
    int *d = in->data;
    if (o->in) { free(_Take(o->in->data)); }
    return *d;
}
