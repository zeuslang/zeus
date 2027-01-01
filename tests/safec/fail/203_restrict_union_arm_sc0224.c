/* EXPECT: [SC0224] */
typedef union U {
    int a;
    float b;
} U;

static void mut_both(int *restrict x, float *restrict y) {
    *x = 1;
    *y = 2.0f;
}

void bad_union_arms(U *u) {
    mut_both(&u->a, &u->b);
}
