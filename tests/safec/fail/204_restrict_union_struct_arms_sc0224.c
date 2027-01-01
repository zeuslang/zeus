/* EXPECT: [SC0224] */
typedef union U {
    struct {
        int x;
        int z;
    } s1;
    struct {
        int w;
        int y;
    } s2;
} U;

static void mut_ints(int *restrict a, int *restrict b) {
    *a = 1;
    *b = 2;
}

void bad_union_struct_arms(U *u) {
    mut_ints(&u->s1.x, &u->s2.y);
}
