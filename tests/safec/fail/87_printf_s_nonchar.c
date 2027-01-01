/* EXPECT: [SC0162] */
#include <stdio.h>
void bad(const int *p) {
    printf("%s\n", p);
}
