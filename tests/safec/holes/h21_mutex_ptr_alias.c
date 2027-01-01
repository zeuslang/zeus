/* EXPECT: [SC0026] */
typedef struct _Capability("mutex") Mutex { int v; } Mutex;
void lock(Mutex *m) _Acquires_lock(m);
void unlock(Mutex *m) _Releases_lock(m);
static Mutex m1 = {0};
static Mutex m2 = {0};
static int g_val _Guarded_by(m2) = 0;
int bad(void) {
    lock(&m1);
    int r = g_val; /* holding m1, NOT m2! */
    unlock(&m1);
    return r;
}
