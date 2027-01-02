/* EXPECT: [SC0053] */
#include <safec.h>
struct _Capability("mutex") Mu { int s; };
__unsafe static void mu_lock(struct Mu *__single m) _Acquires(m) { m->s = 1; }
__unsafe static void mu_unlock(struct Mu *__single m) _Releases(m) { m->s = 0; }
static struct Mu a = { 0 };
static struct Mu b _Acquired_after(a) = { 0 };
static void inverted(void) {
    mu_lock(&b);
    mu_lock(&a);
    mu_unlock(&a);
    mu_unlock(&b);
}
int main(void) { inverted(); return 0; }
