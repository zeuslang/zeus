/* EXPECT: [SC0053] */
/* _Acquired_after/_Acquired_before must reject non-capability global variables. */
#include <safec.h>

static const int not_a_lock_a = 1;
static const int not_a_lock_b _Acquired_after(not_a_lock_a) = 2;

int main(void) { return not_a_lock_a + not_a_lock_b; }
