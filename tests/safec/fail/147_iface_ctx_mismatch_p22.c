/* EXPECT: [SC0196] */
/* Campaign 15 P2-2: mixing vtable of d1 with ctx of d2 in _Interface dispatch must fail [SC0196]. */
#include <stdint.h>

typedef struct DevVt147 {
    int (*read)(void *ctx, uint64_t off);
} DevVt147;

typedef struct _Interface DevIface147 {
    const DevVt147 *vtable;
    void *ctx;
} DevIface147;

typedef struct Uart147 { int x; } Uart147;
typedef struct Timer147 { int y; } Timer147;

static int u147_r(Uart147 *__single u, uint64_t off) { return u->x + (int)off; }
static int t147_r(Timer147 *__single t, uint64_t off) { return t->y + (int)off; }
typedef struct Uart147Vt { int (*read)(Uart147 *__single u, uint64_t off); } Uart147Vt;
typedef struct Timer147Vt { int (*read)(Timer147 *__single t, uint64_t off); } Timer147Vt;
static const Uart147Vt k_u147 = { u147_r };
static const Timer147Vt k_t147 = { t147_r };

int bad_mixed_ctx(void) {
    Uart147 u = { 1 };
    Timer147 t = { 2 };
    DevIface147 d1 = _Make_interface(DevIface147, &k_u147, &u);
    DevIface147 d2 = _Make_interface(DevIface147, &k_t147, &t);
    return d1.vtable->read(d2.ctx, 0u);
}
