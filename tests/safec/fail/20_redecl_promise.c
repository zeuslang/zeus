/* EXPECT: [SC0133] */
int helper(int x);
int helper(int x) __attribute__((pure));
int helper(int x) { return x; }
