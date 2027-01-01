/* EXPECT: [SC0163] */
#include <stdio.h>
void bad(const char *__unsafe_indexable p, int n) {
    printf("%.*s\n", n, p);
}
