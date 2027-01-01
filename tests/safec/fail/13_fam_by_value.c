/* EXPECT: [SC0125] */
struct S { int n; int a[] __counted_by(n); };
int f(struct S s) { return s.n; }
