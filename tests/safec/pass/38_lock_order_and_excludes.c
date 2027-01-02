/* Safe C lock ordering: _Acquired_before, _Acquired_after, _Excludes,
 * transitive static lock inference, and __unsafe spawn callback passing. */
#include <safec.h>
#include <stdio.h>

struct _Capability("mutex") TestLock { int state; };

__unsafe static void lock_acq(struct TestLock *__single m) _Acquires(m) { m->state = 1; }
__unsafe static void lock_rel(struct TestLock *__single m) _Releases(m) { m->state = 0; }

/* Forward-referenced _Acquired_before + chained _Acquired_after: a -> b -> c */
static struct TestLock lock_b;
static struct TestLock lock_a _Acquired_before(lock_b) = { 0 };
static struct TestLock lock_b = { 0 };
static struct TestLock lock_c _Acquired_after(lock_b) = { 0 };
static struct TestLock lock_other = { 0 };

static int g_sum _Guarded_by(lock_a) = 0;
static int g_log _Guarded_by(lock_c) = 0;

static void bump_c(void) {
    lock_acq(&lock_c);
    g_log += 3;
    lock_rel(&lock_c);
}

static void bump_c_deep(void) {
    bump_c();
}

static int declared_direct(void) {
    lock_acq(&lock_a);
    lock_acq(&lock_b);
    g_sum += 10;
    int r = g_sum;
    lock_rel(&lock_b);
    lock_rel(&lock_a);
    return r;
}

static int transitive_chain(void) {
    lock_acq(&lock_a);
    bump_c_deep(); /* a -> b -> c: holding a while taking c via two calls is valid! */
    int r = g_sum;
    lock_rel(&lock_a);
    return r;
}

static void one_at_a_time(void) {
    lock_acq(&lock_other);
    lock_rel(&lock_other);
    lock_acq(&lock_a);
    g_sum += 2;
    lock_rel(&lock_a);
}

void ext_helper_excl(void) _Excludes(&lock_a);
void ext_helper_excl(void) {
    lock_acq(&lock_a);
    g_sum += 5;
    lock_rel(&lock_a);
}

void ext_caller_excl(void) _Excludes(&lock_a, &lock_c);
void ext_caller_excl(void) _Excludes(&lock_c, &lock_a) {
    ext_helper_excl();
    bump_c();
}

__unsafe static void spawn_now(void (*fn)(void)) {
    fn();
}

static void run_spawn(void) {
    spawn_now(bump_c);
}

/* Forward reference from a static local lock to a file-scope global lock declared later */
static void static_local_fwd_order(void) {
    static struct TestLock local_after_late _Acquired_after(lock_late) = { 0 };
    lock_acq(&local_after_late);
    lock_rel(&local_after_late);
}

static struct TestLock lock_late = { 0 };

static void use_lock_late(void) {
    lock_acq(&lock_late);
    static_local_fwd_order();
    lock_rel(&lock_late);
}

int main(void) {
    int a = declared_direct();
    int b = transitive_chain();
    one_at_a_time();
    ext_caller_excl();
    run_spawn();
    use_lock_late();
    lock_acq(&lock_a);
    lock_acq(&lock_c);
    int total = a + b + g_sum + g_log;
    lock_rel(&lock_c);
    lock_rel(&lock_a);
    printf("lock_order=%d\n", total);
    return total == 46 ? 0 : 1;
}
