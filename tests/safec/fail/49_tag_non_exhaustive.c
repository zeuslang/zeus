/* EXPECT: [SC0041] */
struct V {
    int tag;
    union _Tagged_union(tag) {
        int i _When(1);
        double d _When(2);
    } u;
};
int f(const struct V *v) {
    switch (v->tag) {
        case 1: return v->u.i;
    }
    return 0;
}
