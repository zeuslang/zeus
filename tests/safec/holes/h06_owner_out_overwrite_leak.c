/* EXPECT: [SC0003] */
#include <stdlib.h>
void bad_init(int *_Owned _Nullable *out) {
    *out = malloc(sizeof(int)); /* overwrites potentially-live *out without freeing or checking NULL! */
}
