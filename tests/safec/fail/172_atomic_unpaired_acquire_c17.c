/* EXPECT: [SC0220] */
#include <safec.h>
#include <stdatomic.h>

static _Atomic int g_flag = 0;

static void pub(void) {
    /* BUG: relaxed store never releases to the acquire load! */
    atomic_store_explicit(&g_flag, 1, memory_order_relaxed);
}

static int sub(void) {
    return atomic_load_explicit(&g_flag, memory_order_acquire);
}

int main(void) {
    pub();
    return sub();
}
