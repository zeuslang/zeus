/* EXPECT: [SC0001] */
#include <stdlib.h>
int f(void) {
    const char *_Nullable _Until_next_call s = getenv("PATH");
    const char *_Nullable t = getenv("HOME");
    (void)t;
    if (s) { return (int)s[0]; }
    return 0;
}
