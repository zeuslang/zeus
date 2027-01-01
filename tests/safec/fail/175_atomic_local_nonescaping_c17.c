/* EXPECT: [SC0223] */
#include <safec.h>
#include <stdatomic.h>

int main(void) {
    /* BUG: stack-local _Atomic never escapes this function */
    _Atomic int local_only = 0;
    atomic_store(&local_only, 42);
    return atomic_load(&local_only);
}
