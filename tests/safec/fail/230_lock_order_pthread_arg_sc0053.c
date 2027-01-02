/* EXPECT: [SC0053] */
/* Passing a lock-taking function pointer in pthread_create's void *arg slot (index 3)
 * must still be rejected as a kept function pointer; only the start_routine (index 2) is a thread entry. */
#include <safec.h>
#include <stddef.h>

extern int pthread_create(void *thread, const void *attr,
                          void *(*start_routine)(void *), void *arg);

struct _Capability("mutex") Mu { int s; };
__unsafe static void mu_lock(struct Mu *__single m) _Acquires(m) { m->s = 1; }
__unsafe static void mu_unlock(struct Mu *__single m) _Releases(m) { m->s = 0; }

static struct Mu g_a = { 0 };

static void *worker_clean(void *arg) {
    (void)arg;
    return NULL;
}

static void takes_a(void) {
    mu_lock(&g_a);
    mu_unlock(&g_a);
}

int main(void) {
    int tid = 0;
    /* Passing takes_a as the void *arg (index 3) must trigger [SC0053]. */
    (void)pthread_create(&tid, NULL, worker_clean, (void *)takes_a);
    return 0;
}
