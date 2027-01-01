/* EXPECT: [SC0134] */
#include <stddef.h>
void *_Owned _Nullable my_alloc(size_t n);
void *_Owned _Nullable my_alloc(size_t n) __attribute__((alloc_size(1)));
int ok(void) { return 0; }
