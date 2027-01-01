/* EXPECT: [SC0002] */
#include <stdlib.h>
void custom_free(int *_Owned _Owned_by(custom_free) _Nullable p);
int *_Owned _Owned_by(custom_free) _Nullable custom_alloc(void);
void f(void) {
    int *_Owned _Owned_by(custom_free) _Nullable p = custom_alloc();
    if (p) { free(_Take(p)); }
}
