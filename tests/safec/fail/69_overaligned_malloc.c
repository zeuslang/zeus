/* EXPECT: [SC0120] */
#include <stdalign.h>
#include <stdlib.h>
typedef struct BigAlign {
    alignas(64) int v[16];
} BigAlign;
void bad(void) {
    BigAlign *_Owned _Nullable p = (BigAlign *)malloc(sizeof(BigAlign));
    if (p) { free(_Take(p)); }
}
