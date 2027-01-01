/* EXPECT: [SC0027] */
typedef struct _Capability("mutex") Mutex { int v; } Mutex;
void lock(Mutex *m) _Acquires_lock(m);
void unlock(Mutex *m) _Releases_lock(m);
static Mutex mu = {0};
static int g_arr[4] _Guarded_by(mu) = {1, 2, 3, 4};
int bad(void) {
    lock(&mu);
    int *p = &g_arr[0];
    int *q = p + 1; /* derived alias via pointer arithmetic! */
    unlock(&mu);
    return *q; /* use after unlock! */
}
