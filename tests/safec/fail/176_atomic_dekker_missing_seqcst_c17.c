/* EXPECT: [SC0224] */
#include <safec.h>
#include <stdatomic.h>

static _Atomic int g_x = 0;
static _Atomic int g_y = 0;

static int thread1(void) {
    atomic_store_explicit(&g_x, 1, memory_order_release);
    return atomic_load_explicit(&g_y, memory_order_acquire);
}

static int thread2(void) {
    atomic_store_explicit(&g_y, 1, memory_order_release);
    return atomic_load_explicit(&g_x, memory_order_acquire);
}

int main(void) {
    return thread1() + thread2();
}
