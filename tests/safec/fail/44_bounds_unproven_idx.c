/* EXPECT: [SC0031] */
__bounds_proven
int f(const int *__counted_by(n) a, int n, int i) { return a[i]; }
