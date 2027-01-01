/* EXPECT: [SC0018] */
/* Campaign 18 M1 (Bug #1 P0): conditionally initialized _Interface or &uninit _Interface must fail [SC0018]. */
#include <safec.h>
#include <stdint.h>

typedef struct Vt {
    int (*read)(void *ctx, uint64_t off);
} Vt;

typedef struct _Interface Dev {
    const Vt *vtable;
    void *ctx;
} Dev;

typedef struct Impl { int v; } Impl;
static int imp_read(Impl *__single p, uint64_t off) { return p->v + (int)off; }
typedef struct ImpVt { int (*read)(Impl *__single p, uint64_t off); } ImpVt;
static const ImpVt k_vt = { imp_read };

int bad_branch_uninit_iface(int cond) {
    Impl imp = { 1 };
    Dev d;
    if (cond) {
        d = _Make_interface(Dev, &k_vt, &imp);
    }
    return d.vtable->read(d.ctx, 0u);
}
