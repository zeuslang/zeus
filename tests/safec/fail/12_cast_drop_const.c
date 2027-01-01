/* EXPECT: [SC0121] */
int *f(const int *p) { return (int *)p; }
