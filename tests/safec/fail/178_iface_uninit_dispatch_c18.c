/* EXPECT: [SC0018] */
/* Campaign 18 M1 (Bug #1 P0): uninitialized struct _Interface dispatch must fail [SC0018]. */
#include <safec.h>
#include <stdint.h>

typedef struct Vt {
    int (*read)(void *ctx, uint64_t off);
} Vt;

typedef struct _Interface Dev {
    const Vt *vtable;
    void *ctx;
} Dev;

int bad_uninit_iface_dispatch(void) {
    Dev d;
    return d.vtable->read(d.ctx, 1u);
}
