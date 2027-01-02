/* EXPECT: [SC0053] */
#include <safec.h>
struct _Capability("mutex") Mu { int s; };
extern struct Mu z;
struct Mu x _Acquired_after(z) = { 0 };
struct Mu y _Acquired_after(x) = { 0 };
struct Mu z _Acquired_after(y) = { 0 };
int main(void) { return 0; }
