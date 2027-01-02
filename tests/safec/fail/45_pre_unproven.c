/* EXPECT: [SC0054] */
static int get(const int *__counted_by(n) a, int n, int i) _Pre(0 <= i && i < n) {
    return a[i];
}
int f(const int *__counted_by(n) a, int n, int i) { return get(a, n, i); }
