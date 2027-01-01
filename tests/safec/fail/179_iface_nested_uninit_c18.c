/* EXPECT: [SC0018] */
/* Campaign 18 M1 (Bug #1 P0): uninitialized struct containing _Interface field must fail [SC0018]. */
#include <safec.h>
#include <stdint.h>

typedef struct Vt {
    int (*read)(void *ctx, uint64_t off);
} Vt;

typedef struct _Interface Dev {
    const Vt *vtable;
    void *ctx;
} Dev;

typedef struct Holder {
    Dev dev;
    int tag;
} Holder;

int bad_nested_uninit_iface(void) {
    Holder h;
    h.tag = 7;
    return h.dev.vtable->read(h.dev.ctx, 0u);
}
