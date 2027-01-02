/* EXPECT: [SC0025] */
#include <safec.h>
struct _Capability("mutex") Mu { int s; };
__unsafe static void mu_lock(struct Mu *__single m) _Acquires(m) { m->s = 1; }
__unsafe static void mu_unlock(struct Mu *__single m) _Releases(m) { m->s = 0; }
static struct Mu a = { 0 };
static void recurse(int n) {
    mu_lock(&a);
    if (n > 0) { recurse(n - 1); }
    mu_unlock(&a);
}
int main(void) { recurse(2); return 0; }
