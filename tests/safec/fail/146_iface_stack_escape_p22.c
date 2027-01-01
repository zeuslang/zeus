/* EXPECT: [SC0011] */
/* Campaign 15 P2-2: returning _Interface borrowing a stack-local impl must fail [SC0011]. */
#include <stdint.h>

typedef struct DevVt146 {
    int (*read)(void *ctx, uint64_t off);
} DevVt146;

typedef struct _Interface DevIface146 {
    const DevVt146 *vtable;
    void *ctx;
} DevIface146;

typedef struct Uart146 { int x; } Uart146;
static int uart146_r(Uart146 *__single u, uint64_t off) { return u->x + (int)off; }
typedef struct Uart146Vt { int (*read)(Uart146 *__single u, uint64_t off); } Uart146Vt;
static const Uart146Vt k_u146_vt = { uart146_r };

DevIface146 bad_escape_iface(void) {
    Uart146 local_u = { 9 };
    return _Make_interface(DevIface146, &k_u146_vt, &local_u);
}
