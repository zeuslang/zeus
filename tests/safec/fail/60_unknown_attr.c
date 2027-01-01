/* EXPECT: [SC0102] */
__attribute__((custom_non_safec_attr))
int bad(int x) { return x + 1; }
