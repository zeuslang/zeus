/* EXPECT: [SC0151] */
#include <stddef.h>
size_t strlen(const char *s) { (void)s; return 0u; }
