/* EXPECT: [SC0020] */
/* Campaign 18 M1 (Bug #2 soundness): _Nullable _Interface dispatched without null check must fail [SC0020]. */
#include <safec.h>
#include <stddef.h>
#include <stdint.h>

typedef struct Vt {
    int (*read)(void *ctx, uint64_t off);
} Vt;

typedef struct _Interface OptDev {
    const Vt *_Nullable vtable;
    void *_Nullable ctx;
} OptDev;

int bad_nullable_iface_no_check(void) {
    OptDev maybe = { NULL, NULL };
    return maybe.vtable->read(maybe.ctx, 0u);
}
