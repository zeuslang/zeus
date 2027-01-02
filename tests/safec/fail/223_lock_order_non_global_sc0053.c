/* EXPECT: [SC0053] */
#include <safec.h>
struct _Capability("mutex") Mu { int s; };
static struct Mu a = { 0 };
static void bad_local(void) {
    struct Mu loc _Acquired_after(a) = { 0 };
    (void)loc;
}
int main(void) { bad_local(); return 0; }
