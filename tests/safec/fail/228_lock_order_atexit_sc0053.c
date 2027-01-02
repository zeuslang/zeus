/* EXPECT: [SC0053] */
/* Passing a lock-taking function to atexit() (stored for later) must be rejected. */
#include <safec.h>
#include <stdlib.h>

struct _Capability("mutex") Mu { int s; };
__unsafe static void mu_lock(struct Mu *__single m) _Acquires(m) { m->s = 1; }
__unsafe static void mu_unlock(struct Mu *__single m) _Releases(m) { m->s = 0; }

static struct Mu g_a = { 0 };
static void cleanup_a(void) {
    mu_lock(&g_a);
    mu_unlock(&g_a);
}

int main(void) {
    atexit(cleanup_a);
    return 0;
}
