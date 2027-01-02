/* EXPECT: [SC0053] */
/* For a _Callback(fn, userdata) function, only the callback parameter (callback_fn_idx)
 * is invoked synchronously; passing a lock-taking function in userdata must trigger [SC0053]. */
#include <safec.h>
#include <stddef.h>

struct _Capability("mutex") Mu { int s; };
__unsafe static void mu_lock(struct Mu *__single m) _Acquires(m) { m->s = 1; }
__unsafe static void mu_unlock(struct Mu *__single m) _Releases(m) { m->s = 0; }

static struct Mu g_a = { 0 };

static void takes_a(void) {
    mu_lock(&g_a);
    mu_unlock(&g_a);
}

static void noop_cb(void *ctx) {
    (void)ctx;
}

static void run_with_ctx(void (*cb)(void *), void *ctx) __attribute__((callback(1, 2))) {
    cb(ctx);
}

int main(void) {
    /* Param 1 (noop_cb) is the callback; passing takes_a in param 2 (ctx) must fail [SC0053]. */
    run_with_ctx(noop_cb, (void *)takes_a);
    return 0;
}
