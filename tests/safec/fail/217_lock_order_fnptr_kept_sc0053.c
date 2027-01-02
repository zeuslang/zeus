/* EXPECT: [SC0053] */
#include <safec.h>
struct _Capability("mutex") Mu { int s; };
__unsafe static void mu_lock(struct Mu *__single m) _Acquires(m) { m->s = 1; }
__unsafe static void mu_unlock(struct Mu *__single m) _Releases(m) { m->s = 0; }
static struct Mu a = { 0 };
static void takes_a(void) { mu_lock(&a); mu_unlock(&a); }
static void run(void (*f)(void)) { f(); }
static void kept(void) { run(takes_a); }
int main(void) { kept(); return 0; }
