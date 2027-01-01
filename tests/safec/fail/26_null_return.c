/* EXPECT: [SC0023] */
int *_Nonnull f(int *_Nullable p) { return p; }
