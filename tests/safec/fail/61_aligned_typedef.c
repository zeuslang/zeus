/* EXPECT: [SC0103] */
typedef int AlignedInt __attribute__((aligned(32)));
int bad(AlignedInt x) { return x; }
