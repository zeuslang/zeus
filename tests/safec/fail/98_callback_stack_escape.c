/* EXPECT: [SC0011] */
typedef int (*Cb)(void *user);
static void register_cb(Cb cb, void *user) __attribute__((callback(cb, user))) {
    (void)cb;
    (void)user;
}
static int my_cb(void *user) {
    return *(int *)user;
}
void bad(void) {
    int local = 42;
    register_cb(my_cb, &local); /* user is not _Noescape; &local may outlive bad()! */
}
