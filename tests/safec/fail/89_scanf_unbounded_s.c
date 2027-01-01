/* EXPECT: [SC0165] */
#include <stdio.h>
int bad(void) {
    char buf[16];
    return scanf("%s", buf);
}
