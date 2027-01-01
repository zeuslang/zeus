/* EXPECT: [SC0115] */
#include <stdint.h>
int *f(uintptr_t x) { return (int *)x; }
