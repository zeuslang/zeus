/* EXPECT: [SC0040] */
enum Kind { K_INT = 1, K_DBL = 2 };
typedef struct Val {
    enum Kind tag;
    union _Tagged_union(tag) {
        int i _When(K_INT);
        double d _When(K_DBL);
    } u;
} Val;
double bad(void) {
    Val v = { .tag = K_INT, .u = { .i = 7 } };
    v.tag = K_DBL;
    return v.u.d; /* switched tag without writing active member! */
}
