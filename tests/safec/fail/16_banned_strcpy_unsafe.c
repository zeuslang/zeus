/* EXPECT: [SC0150] */
#include <string.h>
__unsafe void f(char *dst, const char *src) { (void)strcpy(dst, src); }
