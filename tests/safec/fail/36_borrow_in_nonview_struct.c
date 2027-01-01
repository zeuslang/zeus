/* EXPECT: [SC0007] */
struct Holder { int *p; };
void f(int *x) {
    struct Holder h = {0};
    h.p = x;
    (void)h;
}
