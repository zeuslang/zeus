/* EXPECT: [SC0222] */
#include <safec.h>
#include <stdatomic.h>

static volatile _Atomic int g_bad = 0;

int main(void) {
    return atomic_load(&g_bad);
}
