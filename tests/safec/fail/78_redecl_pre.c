/* EXPECT: [SC0054] */
int checked_fn(int n);
int checked_fn(int n) _Pre(n >= 0);
int ok(void) { return 0; }
