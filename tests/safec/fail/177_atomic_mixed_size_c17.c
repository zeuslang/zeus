/* EXPECT: [SC0225] */
#include <safec.h>
#include <stdatomic.h>
#include <stdint.h>

typedef union MixedAtom {
    _Atomic(uint32_t) u32;
    _Atomic(uint64_t) u64;
} MixedAtom;

static MixedAtom g_mixed;

int main(void) {
    atomic_store(&g_mixed.u64, 1u);
    return (int)atomic_load(&g_mixed.u32);
}
