/* EXPECT: [SC0112] */
/* Unannotated external calls may have side effects; g(x) + g(x) must still fail [SC0112]. */
extern int g(int x);
int f(int x) { return g(x) + g(x); }
