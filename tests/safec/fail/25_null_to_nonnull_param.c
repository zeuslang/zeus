/* EXPECT: [SC0022] */
static int use(int *_Nonnull p) { return *p; }
int f(int *_Nullable p) { return use(p); }
