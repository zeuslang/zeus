/* EXPECT: [SC0040] */
struct V {
    int tag;
    union _Tagged_union(tag) {
        int i _When(1);
        double d _When(2);
    } u;
};
int f(void) {
    struct V v = { .tag = 1, .u = { .i = 42 } };
    v.tag = 2;
    return (int)v.u.d;
}
