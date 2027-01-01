/* EXPECT: [SC0028] */
#include <stdlib.h>
struct Job { int *borrowed; };
void spawn(struct Job *_Owned _Send j);
void f(void) {
    struct Job *_Owned _Nullable j = malloc(sizeof(struct Job));
    if (j) { spawn(_Take(j)); }
}
