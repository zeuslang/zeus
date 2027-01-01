/* EXPECT: [SC0221] */
#include <safec.h>
#include <stdatomic.h>

static _Atomic int g_word = 0;

int main(void) {
    int exp = 0;
    /* BUG: ignoring bool return of atomic_compare_exchange_weak */
    atomic_compare_exchange_weak(&g_word, &exp, 1);
    return atomic_load(&g_word);
}
