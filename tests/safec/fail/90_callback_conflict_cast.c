/* EXPECT: [SC0175] */
static int bad_cb(int x, void *user) {
    int *a = (int *)user;
    double *b = (double *)user;
    return x + *a + (int)*b;
}
static int run_cb(int (*cb)(int, void *), void *user) __attribute__((callback(1, 2))) {
    return cb(1, user);
}
int bad(void) {
    int v = 5;
    return run_cb(bad_cb, &v);
}
