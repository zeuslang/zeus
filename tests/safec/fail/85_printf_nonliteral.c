/* EXPECT: [SC0160] */
#include <stdio.h>
void bad(const char *fmt) {
    printf(fmt);
}
