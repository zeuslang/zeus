#include <stdatomic.h>

typedef struct __attribute__((capability("mutex"))) MyMutex {
    int raw;
} MyMutex;

extern void my_lock(MyMutex *m) __attribute__((acquire_capability(m)));
extern void my_unlock(MyMutex *m) __attribute__((release_capability(m)));

static MyMutex g_m;
static int g_val __attribute__((guarded_by(g_m))) = 0;

typedef struct AtomicWrap {
    _Atomic int v;
} AtomicWrap;

static AtomicWrap bad_ret_atomic(void) {
    AtomicWrap w = { 0 };
    return w;
}

int bad_lock_merge(int cond) {
    if (cond) {
        my_lock(&g_m);
        g_val = 1;
    }
    int r = g_val;
    if (cond) {
        my_unlock(&g_m);
    }
    return r;
}

int main(void) {
    AtomicWrap w = bad_ret_atomic();
    (void)w;
    return bad_lock_merge(1);
}
