/* EXPECT: [SC0176] */
static int int_cb(int x, void *user) {
    int *a = (int *)user;
    return x + *a;
}
static int run_cb(int (*cb)(int, void *), void *user) __attribute__((callback(1, 2))) {
    return cb(1, user);
}
int bad(void) {
    double d = 3.5;
    return run_cb(int_cb, &d);
}
