/* EXPECT: [SC0028] */
#include <stdlib.h>
typedef struct Inner { int *borrow_ptr; } Inner;
typedef struct Outer { Inner in; } Outer;
void spawn(void (*fn)(Outer *), Outer *_Owned _Send arg);
static void worker(Outer *o) { (void)o; }
void bad(void) {
    Outer *_Owned _Nullable o = malloc(sizeof(Outer));
    if (!o) return;
    spawn(worker, _Take(o)); /* Outer contains nested Inner with non-Send borrow! */
}
