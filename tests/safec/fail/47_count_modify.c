/* EXPECT: [SC0033] */
int f(const int *__counted_by(n) a, int n) {
    n = n + 1;
    (void)a;
    return n;
}
