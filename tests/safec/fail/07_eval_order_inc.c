/* EXPECT: [SC0112] */
int f(int x) { return x + (++x); }
