/* EXPECT: [SC0025] */
typedef struct _Capability("mutex") Mutex { int v; } Mutex;
void lock(Mutex *m) _Acquires_lock(m);
void unlock(Mutex *m) _Releases_lock(m);
static Mutex mu = {0};
static int g_cnt _Guarded_by(mu) = 0;
int bad(int flag) {
    lock(&mu);
    if (flag) {
        return g_cnt; /* lock leak on early return! */
    }
    int r = g_cnt;
    unlock(&mu);
    return r;
}
