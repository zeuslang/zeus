/* EXPECT: [SC0027] */
struct _Capability("mutex") Mu { int s; };
void lock(struct Mu *m) _Acquires_lock(m);
void unlock(struct Mu *m) _Releases_lock(m);
struct Mu G_MU;
int G_X _Guarded_by(G_MU) = 0;
int f(void) {
    lock(&G_MU);
    int *p = &G_X;
    unlock(&G_MU);
    return *p;
}
