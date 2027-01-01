/* EXPECT: [SC0006] */
#include <stdlib.h>
void f(int *p) { free(p); }
