/* EXPECT: [SC0161] */
#include <stdio.h>
int bad(void) {
    int n = 0;
    printf("hi%n", &n);
    return n;
}
