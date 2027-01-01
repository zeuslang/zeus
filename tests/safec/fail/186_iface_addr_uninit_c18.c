/* EXPECT: [SC0018] */
/* Campaign 18 M1 (Bug #1 P0): taking address of uninitialized struct _Interface outside _Out/_Inits must fail [SC0018]. */
#include <safec.h>
#include <stdint.h>

typedef struct Vt {
    int (*read)(void *ctx, uint64_t off);
} Vt;

typedef struct _Interface Dev {
    const Vt *vtable;
    void *ctx;
} Dev;

int bad_addr_uninit_iface(void) {
    Dev d;
    Dev *p = &d;
    return p->vtable->read(p->ctx, 0u);
}
