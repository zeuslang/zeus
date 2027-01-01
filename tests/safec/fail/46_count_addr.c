/* EXPECT: [SC0032] */
int f(const int *__counted_by(n) a, int n) {
    int *p = &n;
    (void)a;
    return *p;
}
