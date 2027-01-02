/* EXPECT: [SC0054] */
static int checked_get(const int *__counted_by(n) a, int n, int i) _Pre(0 <= i && i < n) {
    return a[i];
}
int bad(const int *__counted_by(n) a, int n) {
    int (*fp)(const int *__counted_by(n), int, int) = checked_get;
    return fp(a, n, 0);
}
