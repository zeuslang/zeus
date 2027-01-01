/* EXPECT: [SC0119] */
#include <stdlib.h>
typedef struct HasPtr { int *_Owned _Nullable p; } HasPtr;
void bad(HasPtr *_Owned _Nullable arr) {
    HasPtr *_Owned _Nullable n = (HasPtr *)realloc(arr, sizeof(HasPtr) * 4);
    if (n) { free(_Take(n)); } else { free(_Take(arr)); }
}
