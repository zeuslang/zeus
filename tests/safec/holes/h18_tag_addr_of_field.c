/* EXPECT: [SC0041] */
enum Kind { K_INT = 1, K_DBL = 2 };
typedef struct Val {
    enum Kind tag;
    union _Tagged_union(tag) {
        int i _When(K_INT);
        double d _When(K_DBL);
    } u;
} Val;
int *bad(Val *v) {
    return &v->u.i; /* taking address of tagged union member! */
}
