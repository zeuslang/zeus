/* EXPECT: [SC0204] */
#include <safec.h>

_Deprecated("use new_fn instead")
static int old_fn(int x) {
    return x * 2;
}

int main(void) {
    return old_fn(3);
}
