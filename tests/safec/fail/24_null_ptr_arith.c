/* EXPECT: [SC0021] */
int *f(int *_Nullable p) { return p + 1; }
