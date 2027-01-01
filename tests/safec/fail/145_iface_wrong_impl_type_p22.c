/* EXPECT: [SC0195] */
/* Campaign 15 P2-2: _Make_interface with mismatched concrete impl pointer type must fail [SC0195]. */
#include <stdint.h>

typedef struct DevVt {
    int (*read)(void *ctx, uint64_t off);
} DevVt;

typedef struct _Interface DevIface {
    const DevVt *vtable;
    void *ctx;
} DevIface;

typedef struct UartA { int x; } UartA;
typedef struct TimerB { int y; } TimerB;

static int uart_r(UartA *__single u, uint64_t off) { return u->x + (int)off; }
typedef struct UartAVt { int (*read)(UartA *__single u, uint64_t off); } UartAVt;
static const UartAVt k_uvt = { uart_r };

int bad_iface_type(void) {
    TimerB t = { 7 };
    DevIface d = _Make_interface(DevIface, &k_uvt, &t);
    return d.vtable->read(d.ctx, 0u);
}
