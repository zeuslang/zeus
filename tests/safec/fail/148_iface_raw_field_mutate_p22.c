/* EXPECT: [SC0195] */
/* Campaign 15 P2-2: mutating d.ctx directly on a struct _Interface must fail [SC0195]. */
#include <stdint.h>

typedef struct DevVt148 {
    int (*read)(void *ctx, uint64_t off);
} DevVt148;

typedef struct _Interface DevIface148 {
    const DevVt148 *vtable;
    void *ctx;
} DevIface148;

typedef struct Uart148 { int x; } Uart148;
typedef struct Other148 { double d; } Other148;

static int u148_r(Uart148 *__single u, uint64_t off) { return u->x + (int)off; }
typedef struct Uart148Vt { int (*read)(Uart148 *__single u, uint64_t off); } Uart148Vt;
static const Uart148Vt k_u148 = { u148_r };

int bad_mutate_ctx(void) {
    Uart148 u = { 1 };
    Other148 o = { 3.5 };
    DevIface148 dev = _Make_interface(DevIface148, &k_u148, &u);
    dev.ctx = (void *)&o;
    return dev.vtable->read(dev.ctx, 0u);
}
