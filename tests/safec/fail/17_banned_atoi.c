/* EXPECT: [SC0150] */
#include <stdlib.h>
int f(const char *__null_terminated s) { return atoi(s); }
