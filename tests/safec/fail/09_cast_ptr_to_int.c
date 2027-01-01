/* EXPECT: [SC0116] */
#include <stdint.h>
uintptr_t f(int *p) { return (uintptr_t)p; }
