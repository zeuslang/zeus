/* EXPECT: [SC0040] */
struct Val {
    int tag;
    union _Tagged_union(tag) {
        int i _When(1);
        float f _When(2);
    } u;
};
static void corrupt(struct Val *v) {
    v->tag = 2;
}
float bad(void) {
    struct Val v = { .tag = 1, .u = { .i = 123 } };
    corrupt(&v);
    if (v.tag == 2) { return v.u.f; }
    return 0.0f;
}
