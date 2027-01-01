/* EXPECT: [SC0164] */
#include <stdio.h>
void f(const char *__null_terminated s) { printf("%d\n", s); }
