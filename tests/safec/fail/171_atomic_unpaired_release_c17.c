/* EXPECT: [SC0220] */
#include <safec.h>
#include <stdatomic.h>

static _Atomic int g_flag = 0;

static void pub(void) {
    atomic_store_explicit(&g_flag, 1, memory_order_release);
}

static int sub(void) {
    /* BUG: relaxed load never acquires the release store! */
    return atomic_load_explicit(&g_flag, memory_order_relaxed);
}

int main(void) {
    pub();
    return sub();
}
