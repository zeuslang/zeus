/* EXPECT: [SC0053] */
#include <safec.h>
struct _Capability("mutex") Mu { int s; };
__unsafe static void mu_lock(struct Mu *__single m) _Acquires(m) { m->s = 1; }
__unsafe static void mu_unlock(struct Mu *__single m) _Releases(m) { m->s = 0; }
static struct Mu accounts = { 0 };
static struct Mu log_lock = { 0 };
static void transfer(void) {
    mu_lock(&accounts);
    mu_lock(&log_lock);
    mu_unlock(&log_lock);
    mu_unlock(&accounts);
}
int main(void) { transfer(); return 0; }
